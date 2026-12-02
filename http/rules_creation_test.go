package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

// aliasCreationFixture builds a user scope with an in-scope directory symlink
// "alias" -> "protected" and a deny rule for "/protected". It returns the real
// scope path, the storage, and a signed token.
func aliasCreationFixture(t *testing.T) (string, *storage.Storage, string) {
	t.Helper()

	scope := t.TempDir()
	if err := os.Mkdir(filepath.Join(scope, "protected"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(scope, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, "src", "file.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("protected"), filepath.Join(scope, "alias")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Create: true, Modify: true, Rename: true, Download: true}
	st := denyRuleStorage(t, scope, "/protected", perm, key)
	return scope, st, signToken(t, st, perm, key)
}

// Regression for GHSA-7w29-q235-57m9 and GHSA-77x8-73f4-5485: the alias checks
// must also cover targets that do not exist yet. Creating, copying, renaming,
// or resuming an upload below an in-scope symlink alias may not bypass a rule
// for the tree the object will actually land in.
func TestRulesCoverCreationUnderInScopeSymlinkAlias(t *testing.T) {
	scope, st, signed := aliasCreationFixture(t)
	protected := filepath.Join(scope, "protected")

	run := func(t *testing.T, handler handleFunc, method, target string, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req, err := http.NewRequest(method, target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Auth", signed)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handle(handler, "", st, &settings.Server{}).ServeHTTP(rec, req)
		return rec
	}

	t.Run("upload to a new file", func(t *testing.T) {
		rec := run(t, resourcePostHandler(diskcache.NewNoOp()), http.MethodPost, "/alias/new.txt", "payload", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("VULNERABLE: POST /alias/new.txt = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(protected, "new.txt")); err == nil {
			t.Fatal("VULNERABLE: upload created /protected/new.txt through the alias")
		}
	})

	t.Run("mkdir below the alias", func(t *testing.T) {
		rec := run(t, resourcePostHandler(diskcache.NewNoOp()), http.MethodPost, "/alias/newdir/", "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("VULNERABLE: POST /alias/newdir/ = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(protected, "newdir")); err == nil {
			t.Fatal("VULNERABLE: mkdir created /protected/newdir through the alias")
		}
	})

	t.Run("copy tree to a new destination", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPatch, "/src/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		q := req.URL.Query()
		q.Set("action", "copy")
		q.Set("destination", "/alias/copied")
		req.URL.RawQuery = q.Encode()
		req.Header.Set("X-Auth", signed)
		rec := httptest.NewRecorder()
		handle(resourcePatchHandler(diskcache.NewNoOp()), "", st, &settings.Server{}).ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("VULNERABLE: copy /src/ -> /alias/copied = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(protected, "copied", "file.txt")); err == nil {
			t.Fatal("VULNERABLE: copy landed in /protected/copied through the alias")
		}
	})

	t.Run("rename to a new name below the alias", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPatch, "/src/file.txt", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		q := req.URL.Query()
		q.Set("action", "rename")
		q.Set("destination", "/alias/renamed.txt")
		req.URL.RawQuery = q.Encode()
		req.Header.Set("X-Auth", signed)
		rec := httptest.NewRecorder()
		handle(resourcePatchHandler(diskcache.NewNoOp()), "", st, &settings.Server{}).ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("VULNERABLE: rename /src/file.txt -> /alias/renamed.txt = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(protected, "renamed.txt")); err == nil {
			t.Fatal("VULNERABLE: rename created /protected/renamed.txt through the alias")
		}
		if _, err := os.Stat(filepath.Join(scope, "src", "file.txt")); err != nil {
			t.Fatalf("rename moved the source despite being denied: %v", err)
		}
	})

	t.Run("tus upload to a new file", func(t *testing.T) {
		rec := run(t, tusPostHandler(newMemoryUploadCache()), http.MethodPost, "/alias/tus.txt", "", map[string]string{"Upload-Length": "7"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("VULNERABLE: TUS POST /alias/tus.txt = %d, body=%q; want 403", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(protected, "tus.txt")); err == nil {
			t.Fatal("VULNERABLE: TUS upload created /protected/tus.txt through the alias")
		}
	})
}

// A creation target that is reachable only by spelling the resolved path must
// still be denied, even though no component below the alias exists yet.
func TestRulesDenyUncreatedPathResolvedBelowAlias(t *testing.T) {
	scope := t.TempDir()
	if err := os.Mkdir(filepath.Join(scope, "protected"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("protected"), filepath.Join(scope, "alias")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Create: true}
	st := denyRuleStorage(t, scope, "/protected", perm, key)
	signed := signToken(t, st, perm, key)

	req, _ := http.NewRequest(http.MethodPost, "/alias/deep/deeper/new.txt", strings.NewReader("payload"))
	req.Header.Set("X-Auth", signed)
	rec := httptest.NewRecorder()
	handle(resourcePostHandler(diskcache.NewNoOp()), "", st, &settings.Server{}).ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /alias/deep/deeper/new.txt = %d, body=%q; want 403", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(scope, "protected", "deep", "deeper", "new.txt")); err == nil {
		t.Fatal("VULNERABLE: nested creation landed in /protected through the alias")
	}
}
