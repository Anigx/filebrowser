package fbhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

func auditTestStorage(t *testing.T) (*storage.Storage, []byte) {
	t.Helper()
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatalf("new storage: %v", err)
	}
	key := []byte("test-audit-key")
	if err := st.Settings.Save(&settings.Settings{Key: key}); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	if err := st.Users.Save(&users.User{Username: "admin", Password: "pw", Perm: users.Permissions{Admin: true}}); err != nil {
		t.Fatalf("save admin: %v", err)
	}
	if err := st.Users.Save(&users.User{Username: "member", Password: "pw"}); err != nil {
		t.Fatalf("save member: %v", err)
	}
	return st, key
}

func seedAuditEntries(t *testing.T, st *storage.Storage) {
	t.Helper()
	base := time.Date(2026, time.March, 1, 10, 0, 0, 0, time.UTC)
	for i, action := range []string{audit.ActionUpload, audit.ActionDownload, audit.ActionDelete} {
		entry := audit.Entry{
			Time:     base.Add(time.Duration(i) * time.Minute),
			Action:   action,
			Username: "admin",
			UserID:   1,
			Path:     "/file-" + action,
			IP:       "127.0.0.1",
			Success:  true,
		}
		if err := st.Audit.Add(&entry); err != nil {
			t.Fatalf("add audit entry: %v", err)
		}
	}
}

func auditRequest(t *testing.T, st *storage.Storage, token, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/audit?"+query, nil)
	if token != "" {
		req.Header.Set("X-Auth", token)
	}
	rec := httptest.NewRecorder()
	handle(auditGetHandler, "", st, &settings.Server{}).ServeHTTP(rec, req)
	return rec
}

func TestAuditHandlerAdminGetsNewestFirstPage(t *testing.T) {
	st, key := auditTestStorage(t)
	seedAuditEntries(t, st)
	token := signTokenForUser(t, st, 1, "admin", users.Permissions{Admin: true}, key)

	rec := auditRequest(t, st, token, "page=1&per_page=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%q", rec.Code, rec.Body.String())
	}

	var page audit.Page
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if page.Total != 3 || page.Page != 1 || page.PerPage != 2 || len(page.Entries) != 2 {
		t.Fatalf("unexpected page: %+v", page)
	}
	if page.Entries[0].Action != audit.ActionDelete || page.Entries[1].Action != audit.ActionDownload {
		t.Fatalf("entries not newest-first: %+v", page.Entries)
	}
}

func TestAuditHandlerRejectsNonAdmin(t *testing.T) {
	st, key := auditTestStorage(t)
	seedAuditEntries(t, st)
	token := signTokenForUser(t, st, 2, "member", users.Permissions{}, key)

	if rec := auditRequest(t, st, token, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin status = %d, want 403", rec.Code)
	}
}

func TestAuditHandlerRequiresAuthentication(t *testing.T) {
	st, _ := auditTestStorage(t)
	if rec := auditRequest(t, st, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rec.Code)
	}
}

func TestAuditHandlerFilters(t *testing.T) {
	st, key := auditTestStorage(t)
	seedAuditEntries(t, st)
	token := signTokenForUser(t, st, 1, "admin", users.Permissions{Admin: true}, key)

	rec := auditRequest(t, st, token, "q=download&action=download&user=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%q", rec.Code, rec.Body.String())
	}
	var page audit.Page
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].Action != audit.ActionDownload {
		t.Fatalf("filtered page = %+v", page)
	}
}

func TestAuditHandlerRejectsBadParams(t *testing.T) {
	st, key := auditTestStorage(t)
	token := signTokenForUser(t, st, 1, "admin", users.Permissions{Admin: true}, key)

	for name, query := range map[string]string{
		"page zero":         "page=0",
		"page not a number": "page=abc",
		"per page zero":     "per_page=0",
		"per page too big":  "per_page=101",
		"query too long":    "q=" + url.QueryEscape(strings.Repeat("a", audit.MaxQueryLength+1)),
		"unknown action":    "action=explode",
		"bad from":          "from=not-a-date",
		"reversed range":    "from=2026-03-02&to=2026-03-01",
		"user too long":     "user=" + url.QueryEscape(strings.Repeat("u", maxUserFilterRunes+1)),
		"user zero":         "user=0",
	} {
		t.Run(name, func(t *testing.T) {
			if rec := auditRequest(t, st, token, query); rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body %q)", rec.Code, rec.Body.String())
			}
		})
	}
}
