package fbhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

func auditEndpointRequest(t *testing.T, st *storage.Storage, handler handleFunc, method, target, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("X-Auth", token)
	}
	rec := httptest.NewRecorder()
	handle(handler, "", st, &settings.Server{}).ServeHTTP(rec, req)
	return rec
}

func decodeAuditUnread(t *testing.T, rec *httptest.ResponseRecorder) int {
	t.Helper()
	var body auditUnreadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode unread response %q: %v", rec.Body.String(), err)
	}
	return body.Unread
}

func saveAdminUser(t *testing.T, st *storage.Storage, username string) *users.User {
	t.Helper()
	user := &users.User{
		Username: username,
		Password: "pw",
		Perm:     users.Permissions{Admin: true},
	}
	if err := st.Users.Save(user); err != nil {
		t.Fatalf("save admin %s: %v", username, err)
	}
	return user
}

func TestAuditUnreadIsPerUserAndClearsAfterMarkSeen(t *testing.T) {
	st, key := auditTestStorage(t)
	seedAuditEntries(t, st)

	secondAdmin := saveAdminUser(t, st, "admin2")
	firstToken := signTokenForUser(t, st, 1, "admin", users.Permissions{Admin: true}, key)
	secondToken := signTokenForUser(t, st, secondAdmin.ID, secondAdmin.Username, users.Permissions{Admin: true}, key)

	for name, token := range map[string]string{"first": firstToken, "second": secondToken} {
		rec := auditEndpointRequest(t, st, auditUnreadHandler, http.MethodGet, "/audit/unread", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s admin unread status = %d body=%q", name, rec.Code, rec.Body.String())
		}
		if unread := decodeAuditUnread(t, rec); unread != 3 {
			t.Fatalf("%s admin unread = %d, want 3", name, unread)
		}
	}

	// Reading the log must not create a new entry or change the count by itself.
	if rec := auditRequest(t, st, firstToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	rec := auditEndpointRequest(t, st, auditUnreadHandler, http.MethodGet, "/audit/unread", firstToken)
	if unread := decodeAuditUnread(t, rec); unread != 3 {
		t.Fatalf("unread after viewing = %d, want 3", unread)
	}

	rec = auditEndpointRequest(t, st, auditSeenHandler, http.MethodPost, "/audit/seen", firstToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("mark seen status = %d body=%q", rec.Code, rec.Body.String())
	}
	if unread := decodeAuditUnread(t, rec); unread != 0 {
		t.Fatalf("mark seen returned unread = %d, want 0", unread)
	}

	rec = auditEndpointRequest(t, st, auditUnreadHandler, http.MethodGet, "/audit/unread", firstToken)
	if unread := decodeAuditUnread(t, rec); unread != 0 {
		t.Fatalf("first admin unread after mark = %d, want 0", unread)
	}
	// Marking one admin as seen must not affect another.
	rec = auditEndpointRequest(t, st, auditUnreadHandler, http.MethodGet, "/audit/unread", secondToken)
	if unread := decodeAuditUnread(t, rec); unread != 3 {
		t.Fatalf("second admin unread = %d, want 3", unread)
	}

	entry := audit.Entry{Action: audit.ActionDelete, Username: "member", UserID: 2, Path: "/new.txt", Success: true}
	if err := st.Audit.Add(&entry); err != nil {
		t.Fatalf("add audit entry: %v", err)
	}

	rec = auditEndpointRequest(t, st, auditUnreadHandler, http.MethodGet, "/audit/unread", firstToken)
	if unread := decodeAuditUnread(t, rec); unread != 1 {
		t.Fatalf("first admin unread after new entry = %d, want 1", unread)
	}

	if rec := auditEndpointRequest(t, st, auditSeenHandler, http.MethodPost, "/audit/seen", secondToken); rec.Code != http.StatusOK {
		t.Fatalf("second mark seen status = %d", rec.Code)
	}
	rec = auditEndpointRequest(t, st, auditUnreadHandler, http.MethodGet, "/audit/unread", firstToken)
	if unread := decodeAuditUnread(t, rec); unread != 1 {
		t.Fatalf("first admin unread after second admin marked seen = %d, want 1", unread)
	}
}

func TestAuditBadgeEndpointsRequireAdmin(t *testing.T) {
	st, key := auditTestStorage(t)
	seedAuditEntries(t, st)
	memberToken := signTokenForUser(t, st, 2, "member", users.Permissions{}, key)

	endpoints := []struct {
		name    string
		handler handleFunc
		method  string
		target  string
	}{
		{"unread", auditUnreadHandler, http.MethodGet, "/audit/unread"},
		{"seen", auditSeenHandler, http.MethodPost, "/audit/seen"},
		{"export", auditExportHandler, http.MethodGet, "/audit/export"},
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint.name+" non-admin", func(t *testing.T) {
			rec := auditEndpointRequest(t, st, endpoint.handler, endpoint.method, endpoint.target, memberToken)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
			}
		})
		t.Run(endpoint.name+" unauthenticated", func(t *testing.T) {
			rec := auditEndpointRequest(t, st, endpoint.handler, endpoint.method, endpoint.target, "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401 (body %q)", rec.Code, rec.Body.String())
			}
		})
	}
}
