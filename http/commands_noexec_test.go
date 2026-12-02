//go:build !exec_sandbox

package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestStandardBuildRejectsCommandEndpointBeforeUpgrade(t *testing.T) {
	root := t.TempDir()
	key := []byte("command-disabled-key")
	perm := users.Permissions{Execute: true}
	st := scopedUserStorage(t, root, perm, key)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Auth", signToken(t, st, perm, key))
	rec := httptest.NewRecorder()

	handle(commandsHandler, "", st, &settings.Server{EnableExec: true}).ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("command endpoint status = %d, want 403 before WebSocket upgrade", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "not available in this build") {
		t.Fatalf("command endpoint body = %q, want a build-level rejection", rec.Body.String())
	}
}

func TestStandardBuildAllowsRemovingButNotAddingHooks(t *testing.T) {
	current := map[string][]string{"after_upload": {"/opt/hooks/report"}}
	empty := map[string][]string{"after_upload": {}}
	if addsHooks(current, empty) {
		t.Fatal("removing an existing hook must be allowed for cleanup")
	}
	added := map[string][]string{"after_upload": {"/opt/hooks/report", "/bin/sh"}}
	if !addsHooks(current, added) {
		t.Fatal("adding a hook command must be detected")
	}
}
