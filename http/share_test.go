package fbhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestAdminShareGetsHandlerMatchesOwnerScope(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	ownerScope := filepath.Join(root, "owner")
	if err := os.MkdirAll(ownerScope, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ownerScope, "file.txt"), []byte("shared"), 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatalf("failed to get storage: %v", err)
	}

	owner := &users.User{
		Username: "owner",
		Password: "pw",
		Scope:    "/owner",
		Perm:     users.Permissions{Share: true, Download: true},
	}
	if err := st.Users.Save(owner); err != nil {
		t.Fatalf("failed to save owner: %v", err)
	}

	adminPerm := users.Permissions{Admin: true, Share: true, Download: true}
	admin := &users.User{
		Username: "admin",
		Password: "pw",
		Scope:    "/",
		Perm:     adminPerm,
	}
	if err := st.Users.Save(admin); err != nil {
		t.Fatalf("failed to save admin: %v", err)
	}

	if err := st.Share.Save(&share.Link{Hash: "h", UserID: owner.ID, Path: "/file.txt"}); err != nil {
		t.Fatalf("failed to save share: %v", err)
	}
	key := []byte("test-signing-key")
	if err := st.Settings.Save(&settings.Settings{Key: key}); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "/owner/file.txt", http.NoBody)
	if err != nil {
		t.Fatalf("failed to construct request: %v", err)
	}
	req.Header.Set("X-Auth", signTokenForUser(t, st, admin.ID, admin.Username, adminPerm, key))

	rec := httptest.NewRecorder()
	handle(shareGetsHandler, "", st, &settings.Server{Root: root}).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var links []*share.Link
	if err := json.Unmarshal(rec.Body.Bytes(), &links); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(links) != 1 || links[0].Hash != "h" {
		t.Fatalf("expected admin to see owner share h, got %#v", links)
	}
}

// Regression for the share secret exposure (GHSA-833g-cqhp-h72j): the share API
// must not serialize the bcrypt password hash or the bypass token, while still
// persisting them server-side so password-protected shares keep working.
func TestSharePostHandlerDoesNotLeakSecrets(t *testing.T) {
	root := t.TempDir()
	userScope := filepath.Join(root, "user")
	if err := os.MkdirAll(userScope, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userScope, "file.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Share: true, Download: true}
	st := scopedUserStorage(t, userScope, perm, key)
	signed := signToken(t, st, perm, key)

	body := `{"password":"ShareSecret123!","expires":"24","unit":"hours"}`
	req, _ := http.NewRequest(http.MethodPost, "/file.txt", strings.NewReader(body))
	req.Header.Set("X-Auth", signed)
	rec := httptest.NewRecorder()
	handle(sharePostHandler, "", st, &settings.Server{Root: root}).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%q", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, ok := resp["password_hash"]; ok {
		t.Errorf("VULNERABLE: response leaks password_hash: %s", rec.Body.String())
	}
	if _, ok := resp["token"]; ok {
		t.Errorf("VULNERABLE: response leaks token: %s", rec.Body.String())
	}
	if resp["hasPassword"] != true {
		t.Errorf("expected hasPassword=true, got %v", resp["hasPassword"])
	}

	// The secrets must still be persisted server-side (storm uses the JSON codec,
	// so the storage struct's tags must keep emitting them).
	stored, err := st.Share.GetByHash(resp["hash"].(string))
	if err != nil {
		t.Fatalf("share not stored: %v", err)
	}
	if stored.PasswordHash == "" || stored.Token == "" {
		t.Fatalf("server-side secrets not persisted: hash=%q token=%q", stored.PasswordHash, stored.Token)
	}
}

func TestResourceMutationsRevokeShares(t *testing.T) {
	tests := []struct {
		name        string
		tusUpload   bool
		method      string
		target      string
		wantStatus  int
		destination string
	}{
		{
			name:       "delete",
			method:     http.MethodDelete,
			target:     "/api/resources/source",
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "tus-delete",
			tusUpload:  true,
			method:     http.MethodDelete,
			target:     "/api/tus/source",
			wantStatus: http.StatusNoContent,
		},
		{
			name:        "rename",
			method:      http.MethodPatch,
			target:      "/api/resources/source?action=rename&destination=/moved",
			wantStatus:  http.StatusOK,
			destination: "moved/child.txt",
		},
		{
			name:        "rename-tus-upload",
			tusUpload:   true,
			method:      http.MethodPatch,
			target:      "/api/resources/source?action=rename&destination=/moved",
			wantStatus:  http.StatusOK,
			destination: "moved",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope := t.TempDir()
			key := []byte("test-signing-key")
			perm := users.Permissions{Create: true, Modify: true, Delete: true, Rename: true, Share: true, Download: true}
			st := scopedUserStorage(t, scope, perm, key)
			st.Audit = nil
			token := signToken(t, st, perm, key)
			cache := newMemoryUploadCache()
			t.Cleanup(cache.Close)
			handler, err := NewHandler(nil, diskcache.NewNoOp(), cache, st, &settings.Server{Root: scope}, fstest.MapFS{})
			if err != nil {
				t.Fatal(err)
			}

			paths := []string{"/source"}
			if tt.tusUpload {
				// Leave the upload incomplete so it still has a TUS cache entry.
				req := httptest.NewRequest(http.MethodPost, "/api/tus/source", nil)
				req.Header.Set("X-Auth", token)
				req.Header.Set("Upload-Length", "16")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusCreated {
					t.Fatalf("create TUS upload: status=%d, body=%q", rec.Code, rec.Body.String())
				}
			} else {
				if err := os.Mkdir(filepath.Join(scope, "source"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(scope, "source", "child.txt"), []byte("shared"), 0o600); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, "/source/child.txt")
			}

			links := make([]shareResponse, 0, len(paths))
			for _, name := range paths {
				req := httptest.NewRequest(http.MethodPost, "/api/share"+name, strings.NewReader("{}"))
				req.Header.Set("X-Auth", token)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("create share for %q: status=%d, body=%q", name, rec.Code, rec.Body.String())
				}
				var link shareResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &link); err != nil {
					t.Fatal(err)
				}
				if _, err := st.Share.GetByHash(link.Hash); err != nil {
					t.Fatalf("share for %q must exist before mutation: %v", name, err)
				}
				links = append(links, link)
			}

			req := httptest.NewRequest(tt.method, tt.target, nil)
			req.Header.Set("X-Auth", token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("%s %s: status=%d, want %d, body=%q", tt.method, tt.target, rec.Code, tt.wantStatus, rec.Body.String())
			}
			if _, err := os.Stat(filepath.Join(scope, "source")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("original path must be gone: stat err=%v", err)
			}
			if tt.destination != "" {
				if _, err := os.Stat(filepath.Join(scope, tt.destination)); err != nil {
					t.Errorf("renamed file must exist at %q: %v", tt.destination, err)
				}
			}
			for _, link := range links {
				if _, err := st.Share.GetByHash(link.Hash); !errors.Is(err, fberrors.ErrNotExist) {
					t.Errorf("share for %q must be gone after %s: GetByHash err=%v", link.Path, tt.method, err)
				}
			}
		})
	}
}
