package fbhttp

import (
	"encoding/json"
	"errors"
	"io"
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
	"github.com/filebrowser/filebrowser/v2/storage"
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
	testResourceShareRevocation(t, false)
}

func TestResourceMutationsAbortOnShareRevocationError(t *testing.T) {
	testResourceShareRevocation(t, true)
}

type failingShareDeletion struct {
	share.StorageBackend
	err error
}

func (s failingShareDeletion) Delete(string) error {
	return s.err
}

func (s failingShareDeletion) DeleteWithPathPrefix(string, uint) error {
	return s.err
}

type resourceShareFixture struct {
	store                  *storage.Storage
	handler                http.Handler
	cache                  UploadCache
	root, scope            string
	actorToken, otherToken string
}

func newResourceShareFixture(t *testing.T) resourceShareFixture {
	t.Helper()
	root := t.TempDir()
	scope := filepath.Join(root, "workspace")
	if err := os.Mkdir(scope, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatal(err)
	}
	actor := &users.User{
		Username: "u", Password: "pw", Scope: "/workspace",
		Perm: users.Permissions{Create: true, Modify: true, Delete: true, Rename: true, Share: true, Download: true},
	}
	other := &users.User{Username: "other", Password: "pw", Scope: "/", Perm: users.Permissions{Share: true, Download: true}}
	for _, user := range []*users.User{actor, other} {
		if err := st.Users.Save(user); err != nil {
			t.Fatal(err)
		}
	}
	key := []byte("test-signing-key")
	if err := st.Settings.Save(&settings.Settings{Key: key}); err != nil {
		t.Fatal(err)
	}
	st.Audit = nil
	cache := newMemoryUploadCache()
	t.Cleanup(cache.Close)
	handler, err := NewHandler(nil, diskcache.NewNoOp(), cache, st, &settings.Server{Root: root}, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	return resourceShareFixture{
		store: st, handler: handler, cache: cache, root: root, scope: scope,
		actorToken: signTokenForUser(t, st, actor.ID, actor.Username, actor.Perm, key),
		otherToken: signTokenForUser(t, st, other.ID, other.Username, other.Perm, key),
	}
}

func (f resourceShareFixture) createShare(t *testing.T, name, token string) shareResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/share"+name, strings.NewReader("{}"))
	req.Header.Set("X-Auth", token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create share for %q: status=%d, body=%q", name, rec.Code, rec.Body.String())
	}
	var link shareResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &link); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Share.GetByHash(link.Hash); err != nil {
		t.Fatalf("share for %q must exist before mutation: %v", name, err)
	}
	return link
}

func testResourceShareRevocation(t *testing.T, failRevocation bool) {
	t.Helper()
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
			f := newResourceShareFixture(t)
			scope := f.scope

			paths := []string{"/source"}
			if tt.tusUpload {
				// Leave the upload incomplete so it still has a TUS cache entry.
				req := httptest.NewRequest(http.MethodPost, "/api/tus/source", nil)
				req.Header.Set("X-Auth", f.actorToken)
				req.Header.Set("Upload-Length", "16")
				rec := httptest.NewRecorder()
				f.handler.ServeHTTP(rec, req)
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

			var links []shareResponse
			for _, name := range paths {
				links = append(links, f.createShare(t, name, f.actorToken), f.createShare(t, "/workspace"+name, f.otherToken))
			}
			for _, name := range []string{"source", "workspace/source-other"} {
				if err := os.WriteFile(filepath.Join(f.root, name), []byte("unrelated"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			unrelated := []shareResponse{
				f.createShare(t, "/source", f.otherToken),
				f.createShare(t, "/workspace/source-other", f.otherToken),
			}

			shareStore := f.store.Share
			if failRevocation {
				f.store.Share = share.NewStorage(failingShareDeletion{shareStore, errors.New("injected share deletion failure")})
			}

			req := httptest.NewRequest(tt.method, tt.target, nil)
			req.Header.Set("X-Auth", f.actorToken)
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			if failRevocation {
				if rec.Code != http.StatusInternalServerError {
					t.Errorf("failed share deletion: status=%d, want 500, body=%q", rec.Code, rec.Body.String())
				}
				for _, name := range paths {
					if _, err := os.Stat(filepath.Join(scope, name)); err != nil {
						t.Errorf("source %q must survive a failed share deletion: %v", name, err)
					}
				}
				if tt.destination != "" {
					if _, err := os.Stat(filepath.Join(scope, tt.destination)); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("destination must not be created: stat err=%v", err)
					}
				}
				for _, link := range links {
					if _, err := shareStore.GetByHash(link.Hash); err != nil {
						t.Errorf("injected failure must leave share for %q in storage: %v", link.Path, err)
					}
				}
				if tt.tusUpload {
					if _, err := f.cache.Get(filepath.Join(scope, "source")); err != nil {
						t.Errorf("TUS upload must remain registered for retry: %v", err)
					}
				}
				return
			}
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
				if _, err := shareStore.GetByHash(link.Hash); !errors.Is(err, fberrors.ErrNotExist) {
					t.Errorf("share for %q must be gone after %s: GetByHash err=%v", link.Path, tt.method, err)
				}
			}
			for _, link := range unrelated {
				if _, err := shareStore.GetByHash(link.Hash); err != nil {
					t.Errorf("unrelated share for %q must survive: %v", link.Path, err)
				}
			}
		})
	}
}

func TestResourceShareRevocationThroughSymlinks(t *testing.T) {
	for _, tt := range []struct {
		name        string
		deletePath  string
		revoked     []string
		retained    []string
		removedFile string
	}{
		{
			name:        "delete-through-symlinked-parent",
			deletePath:  "/via/source",
			revoked:     []string{"/actual/source/file", "/alias/file", "/chain", "/relative"},
			retained:    []string{"/keep"},
			removedFile: "actual/source",
		},
		{
			name:        "delete-symlink-itself",
			deletePath:  "/alias",
			revoked:     []string{"/alias", "/alias/file"},
			retained:    []string{"/actual/source/file", "/chain", "/relative", "/keep"},
			removedFile: "alias",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newResourceShareFixture(t)
			for _, name := range []string{"actual/source", "actual/subdir"} {
				if err := os.MkdirAll(filepath.Join(f.scope, name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"keep", "actual/source/file"} {
				if err := os.WriteFile(filepath.Join(f.scope, name), []byte("shared"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range map[string]string{
				"via": "actual", "alias": "actual/source", "actual/source/out": "../../keep",
				"chain": "actual/source/out", "step": "actual/subdir", "relative": "step/../source/file",
			} {
				if err := os.Symlink(filepath.FromSlash(target), filepath.Join(f.scope, name)); err != nil {
					if errors.Is(err, os.ErrPermission) {
						t.Skipf("symlinks unavailable: %v", err)
					}
					t.Fatal(err)
				}
			}
			var revoke, retain []shareResponse
			for _, name := range tt.revoked {
				revoke = append(revoke, f.createShare(t, "/workspace"+name, f.otherToken))
			}
			for _, name := range tt.retained {
				retain = append(retain, f.createShare(t, "/workspace"+name, f.otherToken))
			}

			req := httptest.NewRequest(http.MethodDelete, "/api/resources"+tt.deletePath, nil)
			req.Header.Set("X-Auth", f.actorToken)
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("delete: status=%d, body=%q", rec.Code, rec.Body.String())
			}
			if _, err := os.Lstat(filepath.Join(f.scope, tt.removedFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("source entry must be gone: stat err=%v", err)
			}
			for _, link := range revoke {
				if _, err := f.store.Share.GetByHash(link.Hash); !errors.Is(err, fberrors.ErrNotExist) {
					t.Errorf("share for %q must be revoked: GetByHash err=%v", link.Path, err)
				}
			}
			for _, link := range retain {
				if _, err := f.store.Share.GetByHash(link.Hash); err != nil {
					t.Errorf("unrelated share for %q must survive: %v", link.Path, err)
				}
				if _, err := os.Stat(filepath.Join(f.root, link.Path)); err != nil {
					t.Errorf("unrelated resource for %q must survive: %v", link.Path, err)
				}
			}
		})
	}
}

type shareRequestBody struct {
	io.Reader
	beforeFirstRead func()
}

func (b *shareRequestBody) Read(p []byte) (int, error) {
	if b.beforeFirstRead != nil {
		b.beforeFirstRead()
		b.beforeFirstRead = nil
	}
	return b.Reader.Read(p)
}

func TestShareCreationRechecksPathAfterResourceDeletion(t *testing.T) {
	f := newResourceShareFixture(t)
	if err := os.WriteFile(filepath.Join(f.scope, "source"), []byte("shared"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := &shareRequestBody{
		Reader: strings.NewReader("{}"),
		// The share handler already checked the target when it reads the
		// request body. Delete it before the handler tries to save the link.
		beforeFirstRead: func() {
			req := httptest.NewRequest(http.MethodDelete, "/api/resources/source", nil)
			req.Header.Set("X-Auth", f.actorToken)
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("delete: status=%d, body=%q", rec.Code, rec.Body.String())
			}
		},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/share/workspace/source", body)
	req.Header.Set("X-Auth", f.otherToken)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("share for deleted source: status=%d, want 404", rec.Code)
	}
	links, err := f.store.Share.All()
	if err != nil && !errors.Is(err, fberrors.ErrNotExist) {
		t.Fatal(err)
	}
	if len(links) != 0 {
		t.Errorf("share for deleted source was persisted")
	}
}
