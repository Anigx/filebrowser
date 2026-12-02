package fbhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
)

// denyRuleStorage builds a scoped storage whose global settings deny denyPath.
func denyRuleStorage(t *testing.T, userScope, denyPath string, perm users.Permissions, key []byte) *storage.Storage {
	t.Helper()
	st := scopedUserStorage(t, userScope, perm, key)
	if err := st.Settings.Save(&settings.Settings{
		Key:   key,
		Rules: []rules.Rule{{Path: denyPath, Allow: false}},
	}); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}
	return st
}

// Regression for GHSA-fgm5-pw99-w2p7: a path is canonicalized before it is
// matched against the rules, so a traversal sequence cannot reach a denied file
// by spelling its way there. gorilla/mux cleans forward-slash traversal before
// routing, so this is defense in depth on POSIX; on Windows the equivalent
// backslash form reaches the handler intact, which cleanSeparators covers.
func TestRuleDeniesTraversalToDeniedPath(t *testing.T) {
	userScope := t.TempDir()
	if err := os.MkdirAll(filepath.Join(userScope, "allow"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userScope, "Secret.txt"), []byte("SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Download: true}
	st := denyRuleStorage(t, userScope, "/Secret.txt", perm, key)

	req, _ := http.NewRequest(http.MethodGet, "/allow/../Secret.txt", http.NoBody)
	req.Header.Set("X-Auth", signToken(t, st, perm, key))
	rec := httptest.NewRecorder()
	handle(rawHandler, "", st, &settings.Server{}).ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("VULNERABLE: GET /allow/../Secret.txt = %d, body=%q; want 403", rec.Code, rec.Body.String())
	}
}

// A symlink that remains inside the user's scope is legitimate filesystem
// topology, but it must not provide a second, unruled name for a protected
// target. The request is authorized before opening the file, so this exercises
// resolution in the rule checker rather than relying on the scoped FS escape
// guard (which correctly permits this in-scope link).
func TestRuleDeniesInScopeSymlinkAliasToProtectedTarget(t *testing.T) {
	userScope := t.TempDir()
	if err := os.Mkdir(filepath.Join(userScope, "protected"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userScope, "protected", "secret.txt"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("protected", "secret.txt"), filepath.Join(userScope, "alias.txt")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Download: true}
	st := denyRuleStorage(t, userScope, "/protected/secret.txt", perm, key)
	req := httptest.NewRequest(http.MethodGet, "/alias.txt", http.NoBody)
	req.Header.Set("X-Auth", signToken(t, st, perm, key))
	rec := httptest.NewRecorder()
	handle(rawHandler, "", st, &settings.Server{}).ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("VULNERABLE: GET /alias.txt = %d, body=%q; want 403", rec.Code, rec.Body.String())
	}
}

func TestCopyTreeRulesCoverSymlinkRoot(t *testing.T) {
	scope := t.TempDir()
	target := filepath.Join(scope, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "entry.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(scope, "alias")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	d := &data{
		server:   &settings.Server{},
		settings: &settings.Settings{},
		user:     &users.User{Fs: files.NewScopedFs(afero.NewOsFs(), scope)},
	}
	for _, path := range []string{"/target/entry.txt", "/alias/entry.txt", "/destination/entry.txt"} {
		t.Run(path, func(t *testing.T) {
			d.settings.Rules = []rules.Rule{{Path: path, Allow: false}}
			if err := checkCopyDescendants(d, "/alias", "/destination"); !errors.Is(err, fberrors.ErrPermissionDenied) {
				t.Fatalf("copy tree authorization with rule %q: got %v; want permission denied", path, err)
			}
		})
	}

	d.settings.Rules = []rules.Rule{{Path: "/unrelated", Allow: false}}
	if err := checkCopyDescendants(d, "/alias", "/destination"); err != nil {
		t.Fatalf("copy tree authorization rejected an allowed symlink target: %v", err)
	}
}

// Canonicalizing the request path must not drop a trailing separator: POST
// distinguishes "/dir/" (create a directory) from "/dir" (write a file), and
// PUT rejects the directory form outright.
func TestCanonicalizeRequestPathKeepsTrailingSlash(t *testing.T) {
	userScope := t.TempDir()

	key := []byte("test-signing-key")
	perm := users.Permissions{Create: true, Modify: true}
	st := scopedUserStorage(t, userScope, perm, key)
	signed := signToken(t, st, perm, key)

	t.Run("post creates a directory", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, "/newdir/", http.NoBody)
		req.Header.Set("X-Auth", signed)
		rec := httptest.NewRecorder()
		handle(resourcePostHandler(diskcache.NewNoOp()), "", st, &settings.Server{}).ServeHTTP(rec, req)

		info, err := os.Stat(filepath.Join(userScope, "newdir"))
		if err != nil {
			t.Fatalf("POST /newdir/ = %d, body=%q; directory not created: %v", rec.Code, rec.Body.String(), err)
		}
		if !info.IsDir() {
			t.Error("POST /newdir/ created a file, not a directory")
		}
	})

	t.Run("put rejects a directory path", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPut, "/newdir/", http.NoBody)
		req.Header.Set("X-Auth", signed)
		rec := httptest.NewRecorder()
		handle(resourcePutHandler, "", st, &settings.Server{}).ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("PUT /newdir/ = %d; want 405", rec.Code)
		}
	})
}
