package fbhttp

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/users"
)

func parseAuditCSV(t *testing.T, body []byte) [][]string {
	t.Helper()
	if !bytes.HasPrefix(body, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("export does not start with a UTF-8 BOM: %q", body[:min(len(body), 16)])
	}

	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(body), "\ufeff")))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v\n%s", err, body)
	}
	return records
}

func TestAuditExportCSVStreamsFilteredEntries(t *testing.T) {
	st, key := auditTestStorage(t)
	base := time.Date(2026, time.March, 1, 10, 0, 0, 0, time.UTC)
	size := int64(1234)

	entries := []audit.Entry{
		{
			Time:        base,
			Action:      audit.ActionUpload,
			Username:    "member",
			UserID:      2,
			Path:        "/line\nbreak \"quoted\", comma.txt",
			Destination: "/archive/line\nbreak \"quoted\", comma.txt",
			Size:        &size,
			IP:          "192.0.2.7",
			UserAgent:   "=HYPERLINK(\"http://evil.example\")",
			Method:      http.MethodPost,
			RequestPath: "/api/resources/line.txt",
			Success:     true,
			ShareID:     "+share-id",
		},
		{
			Time:     base.Add(time.Minute),
			Action:   audit.ActionUpload,
			Username: "member",
			UserID:   2,
			Path:     "/ordinary.txt",
			IP:       "192.0.2.8",
			Success:  true,
		},
		{
			Time:     base.Add(2 * time.Minute),
			Action:   audit.ActionDownload,
			Username: "admin",
			UserID:   1,
			Path:     "/excluded.txt",
			IP:       "192.0.2.9",
			Success:  true,
		},
	}
	for i := range entries {
		if err := st.Audit.Add(&entries[i]); err != nil {
			t.Fatalf("add audit entry: %v", err)
		}
	}

	token := signTokenForUser(t, st, 1, "admin", users.Permissions{Admin: true}, key)
	// Paging parameters must not limit an export.
	rec := auditEndpointRequest(t, st, auditExportHandler, http.MethodGet,
		"/audit/export?action=upload&user=member&page=2&per_page=1", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d body=%q", rec.Code, rec.Body.String())
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/csv") {
		t.Fatalf("Content-Type = %q, want text/csv", contentType)
	}
	disposition := rec.Header().Get("Content-Disposition")
	if !strings.Contains(disposition, "attachment;") || !strings.Contains(disposition, "audit-log-") || !strings.Contains(disposition, ".csv") {
		t.Fatalf("Content-Disposition = %q", disposition)
	}

	records := parseAuditCSV(t, rec.Body.Bytes())
	if len(records) != 3 {
		t.Fatalf("records = %d, want header + 2 filtered rows:\n%v", len(records), records)
	}
	if got, want := records[0], auditCSVHeader; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("header = %v, want %v", got, want)
	}

	rows := records[1:]
	// Newest filtered entry comes first.
	row := rows[0]
	if len(row) != len(auditCSVHeader) {
		t.Fatalf("row has %d fields, want %d: %v", len(row), len(auditCSVHeader), row)
	}
	want := []string{
		"2026-03-01T10:01:00Z",
		"upload",
		"member",
		"2",
		"/ordinary.txt",
		"",
		"",
		"192.0.2.8",
		"",
		"",
		"",
		"true",
		"",
	}
	if strings.Join(row, "|") != strings.Join(want, "|") {
		t.Fatalf("row = %q, want %q", row, want)
	}

	row = rows[1]
	if row[0] != "2026-03-01T10:00:00Z" || row[1] != "upload" || row[2] != "member" || row[3] != "2" {
		t.Fatalf("unexpected first columns: %v", row)
	}
	if row[4] != "/line\nbreak \"quoted\", comma.txt" {
		t.Fatalf("path round-trip = %q", row[4])
	}
	if row[5] != "/archive/line\nbreak \"quoted\", comma.txt" {
		t.Fatalf("destination round-trip = %q", row[5])
	}
	if row[6] != "1234" {
		t.Fatalf("size = %q, want 1234", row[6])
	}
	if row[7] != "192.0.2.7" {
		t.Fatalf("ip = %q", row[7])
	}
	if row[8] != "'=HYPERLINK(\"http://evil.example\")" {
		t.Fatalf("user agent not neutralised: %q", row[8])
	}
	if row[9] != http.MethodPost || row[10] != "/api/resources/line.txt" || row[11] != "true" {
		t.Fatalf("unexpected trailing columns: %v", row[9:])
	}
	if row[12] != "'+share-id" {
		t.Fatalf("share id not neutralised: %q", row[12])
	}

	if strings.Contains(rec.Body.String(), "\r\n") {
		// encoding/csv terminates rows with \n. A \r\n here would mean the
		// embedded newline was not preserved as data.
		t.Fatalf("unexpected CRLF in export")
	}
}

func TestNeutralizeCSVFormula(t *testing.T) {
	cases := map[string]string{
		"":                     "",
		"plain":                "plain",
		"=1+1":                 "'=1+1",
		"+cmd":                 "'+cmd",
		"-cmd":                 "'-cmd",
		"@SUM(1+1)":            "'@SUM(1+1)",
		"\tcmd":                "'\tcmd",
		"\rcmd":                "'\rcmd",
		" =space-not-prefix":   " =space-not-prefix",
		"file,with,commas.txt": "file,with,commas.txt",
	}
	for input, want := range cases {
		if got := neutralizeCSVFormula(input); got != want {
			t.Fatalf("neutralizeCSVFormula(%q) = %q, want %q", input, got, want)
		}
	}
}
