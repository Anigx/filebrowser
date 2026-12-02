package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
)

// foldFS lower-cases every lookup, so a host case-sensitive filesystem behaves
// like a case-insensitive mount. Names are stored in lower case. It models the
// lookup folding that matters for a rule path but not a kernel's Unicode
// normalization or its Windows-specific aliases.
type foldFS struct {
	afero.Fs
}

func foldName(name string) string {
	return strings.ToLower(filepath.Clean(name))
}

func (f foldFS) Open(name string) (afero.File, error) {
	return f.Fs.Open(foldName(name))
}

func (f foldFS) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return f.Fs.OpenFile(foldName(name), flag, perm)
}

func (f foldFS) Stat(name string) (os.FileInfo, error) {
	return f.Fs.Stat(foldName(name))
}

func (f foldFS) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	if lstat, ok := f.Fs.(afero.Lstater); ok {
		return lstat.LstatIfPossible(foldName(name))
	}
	info, err := f.Fs.Stat(foldName(name))
	return info, false, err
}

// storageWithUserFS returns storage whose user reads through fs without a
// ScopedFs wrapper, so a test filesystem can sit behind the rule checker.
func storageWithUserFS(t *testing.T, fs afero.Fs, perm users.Permissions, key []byte) *storage.Storage {
	t.Helper()
	st := scopedUserStorage(t, t.TempDir(), perm, key)
	base := st.Users.(*customFSUser)
	st.Users = &customFSUser{Store: base.Store, fs: fs, followExternal: true}
	return st
}

func saveDenyRules(t *testing.T, st *storage.Storage, key []byte, paths ...string) {
	t.Helper()
	saved := make([]rules.Rule, 0, len(paths))
	for _, path := range paths {
		saved = append(saved, rules.Rule{Path: path, Allow: false})
	}
	if err := st.Settings.Save(&settings.Settings{Key: key, Rules: saved}); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}
}

// Regression for GHSA-fgm5-pw99-w2p7: a rule for /Shared/secret must cover
// /shared/secret when the filesystem serving that path folds case. The
// filesystem is read-only, so the decision cannot rely on creating a probe
// file. The comparison also ignores server.CaseInsensitiveFs: a global flag for
// the server root cannot describe a different mount below it.
func TestRuleCaseVariantFollowsPathFilesystem(t *testing.T) {
	key := []byte("test-signing-key")
	perm := users.Permissions{Download: true}

	t.Run("case-insensitive read-only mount denies case variant", func(t *testing.T) {
		scope := t.TempDir()
		if err := os.MkdirAll(filepath.Join(scope, "shared", "empty"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scope, "shared", "secret"), []byte("SECRET"), 0o644); err != nil {
			t.Fatal(err)
		}

		fs := afero.NewReadOnlyFs(foldFS{Fs: afero.NewBasePathFs(afero.NewOsFs(), scope)})
		st := storageWithUserFS(t, fs, perm, key)
		saveDenyRules(t, st, key, "/Shared/secret", "/Shared/empty")
		signed := signToken(t, st, perm, key)

		get := func(path string) *httptest.ResponseRecorder {
			req, _ := http.NewRequest(http.MethodGet, path, http.NoBody)
			req.Header.Set("X-Auth", signed)
			rec := httptest.NewRecorder()
			// CaseInsensitiveFs is false: the path's filesystem decides.
			handle(rawHandler, "", st, &settings.Server{FollowExternalSymlinks: true}).ServeHTTP(rec, req)
			return rec
		}

		if rec := get("/Shared/secret"); rec.Code != http.StatusForbidden {
			t.Errorf("GET /Shared/secret = %d; want 403", rec.Code)
		}
		if rec := get("/shared/secret"); rec.Code != http.StatusForbidden {
			t.Errorf("VULNERABLE: GET /shared/secret = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
		if rec := get("/shared/empty"); rec.Code != http.StatusForbidden {
			t.Errorf("VULNERABLE: GET /shared/empty = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("case-sensitive path keeps exact semantics", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		if err := fs.MkdirAll("/Shared", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := afero.WriteFile(fs, "/Shared/secret", []byte("SECRET"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := fs.MkdirAll("/shared", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := afero.WriteFile(fs, "/shared/secret", []byte("PUBLIC"), 0o644); err != nil {
			t.Fatal(err)
		}

		st := storageWithUserFS(t, fs, perm, key)
		saveDenyRules(t, st, key, "/Shared/secret")
		signed := signToken(t, st, perm, key)

		get := func(path string) *httptest.ResponseRecorder {
			req, _ := http.NewRequest(http.MethodGet, path, http.NoBody)
			req.Header.Set("X-Auth", signed)
			rec := httptest.NewRecorder()
			// The stale global flag must not widen the rule on this path.
			handle(rawHandler, "", st, &settings.Server{FollowExternalSymlinks: true, CaseInsensitiveFs: true}).ServeHTTP(rec, req)
			return rec
		}

		if rec := get("/Shared/secret"); rec.Code != http.StatusForbidden {
			t.Errorf("GET /Shared/secret = %d; want 403", rec.Code)
		}
		rec := get("/shared/secret")
		if rec.Code != http.StatusOK {
			t.Errorf("GET /shared/secret = %d, body=%q; want 200", rec.Code, rec.Body.String())
		}
		if body := rec.Body.String(); body != "PUBLIC" {
			t.Errorf("GET /shared/secret returned %q; want the distinct case-sensitive file", body)
		}
	})
}
