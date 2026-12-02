package bolt

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/audit"
)

func testAuditBackend(t *testing.T, maxEntries int) auditBackend {
	t.Helper()
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return auditBackend{db: db, maxEntries: maxEntries}
}

func addAuditEntry(t *testing.T, store audit.Store, entry audit.Entry) {
	t.Helper()
	if err := store.Add(&entry); err != nil {
		t.Fatalf("add audit entry: %v", err)
	}
}

func TestAuditStoreNewestFirstPaging(t *testing.T) {
	store := testAuditBackend(t, 100)
	base := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		addAuditEntry(t, store, audit.Entry{
			Time:     base.Add(time.Duration(i) * time.Minute),
			Action:   audit.ActionUpload,
			Username: "alice",
			UserID:   1,
			Path:     fmt.Sprintf("/file-%d", i),
			Success:  true,
		})
	}

	page, err := store.List(audit.Filter{Page: 1, PerPage: 2})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if page.Total != 5 || len(page.Entries) != 2 {
		t.Fatalf("page 1 = total %d entries %d, want 5/2", page.Total, len(page.Entries))
	}
	if page.Entries[0].Path != "/file-5" || page.Entries[1].Path != "/file-4" {
		t.Fatalf("page 1 not newest-first: %v, %v", page.Entries[0].Path, page.Entries[1].Path)
	}

	page, err = store.List(audit.Filter{Page: 3, PerPage: 2})
	if err != nil {
		t.Fatalf("list page 3: %v", err)
	}
	if page.Total != 5 || len(page.Entries) != 1 || page.Entries[0].Path != "/file-1" {
		t.Fatalf("page 3 = total %d entries %+v", page.Total, page.Entries)
	}

	page, err = store.List(audit.Filter{Page: 9, PerPage: 2})
	if err != nil {
		t.Fatalf("list beyond range: %v", err)
	}
	if page.Total != 5 || len(page.Entries) != 0 {
		t.Fatalf("page beyond range = total %d entries %d", page.Total, len(page.Entries))
	}
}

func TestAuditStoreSearchAndFilters(t *testing.T) {
	store := testAuditBackend(t, 100)
	base := time.Date(2026, time.February, 1, 8, 0, 0, 0, time.UTC)
	entries := []audit.Entry{
		{Time: base, Action: audit.ActionUpload, Username: "alice", UserID: 1, Path: "/docs/report.pdf", IP: "10.0.0.1", UserAgent: "Firefox/120", Success: true},
		{Time: base.Add(time.Hour), Action: audit.ActionDownload, Username: "ALICE", UserID: 1, Path: "/docs/report.pdf", IP: "10.0.0.2", UserAgent: "Chrome/120", Success: true},
		{Time: base.Add(2 * time.Hour), Action: audit.ActionDelete, Username: "bob", UserID: 2, Path: "/tmp/old.txt", IP: "192.0.2.5", UserAgent: "curl/8", Success: false},
		{Time: base.Add(3 * time.Hour), Action: audit.ActionRename, Username: "bob", UserID: 2, Path: "/tmp/new.txt", Destination: "/archive/new.txt", IP: "192.0.2.5", Success: true},
	}
	for _, entry := range entries {
		addAuditEntry(t, store, entry)
	}

	cases := []struct {
		name   string
		filter audit.Filter
		want   int
	}{
		{"username case-insensitive", audit.Filter{Query: "AlIcE"}, 2},
		{"path search", audit.Filter{Query: "report"}, 2},
		{"action search", audit.Filter{Query: "downLOAD"}, 1},
		{"ip search", audit.Filter{Query: "192.0.2.5"}, 2},
		{"user agent search", audit.Filter{Query: "firefox"}, 1},
		{"destination search", audit.Filter{Query: "archive"}, 1},
		{"action filter", audit.Filter{Action: audit.ActionUpload}, 1},
		{"user id filter", audit.Filter{UserID: 2}, 2},
		{"username filter", audit.Filter{Username: "bob"}, 2},
		{"from filter", audit.Filter{From: timePtr(base.Add(90 * time.Minute))}, 2},
		{"to filter", audit.Filter{To: timePtr(base.Add(90 * time.Minute))}, 2},
		{"combined", audit.Filter{Query: "bob", Action: audit.ActionRename}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.filter.Page, tc.filter.PerPage = 1, 100
			page, err := store.List(tc.filter)
			if err != nil {
				t.Fatalf("list: %v", err)
			}
			if page.Total != tc.want {
				t.Fatalf("total = %d, want %d (entries %+v)", page.Total, tc.want, page.Entries)
			}
		})
	}
}

func TestAuditStorePrunesOldestEntries(t *testing.T) {
	store := testAuditBackend(t, 3)
	base := time.Now().UTC()
	for i := 1; i <= 6; i++ {
		addAuditEntry(t, store, audit.Entry{
			Time:    base.Add(time.Duration(i) * time.Second),
			Action:  audit.ActionUpload,
			Path:    fmt.Sprintf("/file-%d", i),
			Success: true,
		})
	}

	page, err := store.List(audit.Filter{Page: 1, PerPage: 100})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if page.Total != 3 || len(page.Entries) != 3 {
		t.Fatalf("pruned total = %d entries %d, want 3/3", page.Total, len(page.Entries))
	}
	for i, want := range []string{"/file-6", "/file-5", "/file-4"} {
		if page.Entries[i].Path != want {
			t.Fatalf("entry %d = %q, want %q", i, page.Entries[i].Path, want)
		}
	}
}

func TestAuditStoreConcurrentWrites(t *testing.T) {
	store := testAuditBackend(t, 1000)
	const workers, perWorker = 8, 25

	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				err := store.Add(&audit.Entry{
					Time:     time.Now().UTC(),
					Action:   audit.ActionUpload,
					Username: fmt.Sprintf("user-%d", worker),
					UserID:   uint(worker + 1),
					Path:     fmt.Sprintf("/worker-%d/file-%d", worker, i),
					Success:  true,
				})
				if err != nil {
					errs <- err
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent add: %v", err)
	}

	page, err := store.List(audit.Filter{Page: 1, PerPage: workers * perWorker})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if page.Total != workers*perWorker {
		t.Fatalf("total = %d, want %d", page.Total, workers*perWorker)
	}
	seen := make(map[uint64]bool, len(page.Entries))
	for _, entry := range page.Entries {
		if entry.ID == 0 || seen[entry.ID] {
			t.Fatalf("invalid or duplicate entry ID %d", entry.ID)
		}
		seen[entry.ID] = true
	}
}

func TestAuditStoreUnreadPerUser(t *testing.T) {
	store := testAuditBackend(t, 100)
	for i := 0; i < 3; i++ {
		addAuditEntry(t, store, audit.Entry{
			Action:  audit.ActionUpload,
			Path:    fmt.Sprintf("/file-%d", i),
			Success: true,
		})
	}

	assertUnread(t, store, 1, 3)
	assertUnread(t, store, 2, 3)

	if err := store.MarkSeen(1); err != nil {
		t.Fatalf("mark seen: %v", err)
	}
	assertUnread(t, store, 1, 0)
	// A different admin has independent state.
	assertUnread(t, store, 2, 3)

	addAuditEntry(t, store, audit.Entry{Action: audit.ActionDelete, Success: true})
	assertUnread(t, store, 1, 1)
	assertUnread(t, store, 2, 4)

	if err := store.MarkSeen(2); err != nil {
		t.Fatalf("mark seen user 2: %v", err)
	}
	assertUnread(t, store, 1, 1)
	assertUnread(t, store, 2, 0)
}

func TestAuditStoreUnreadIsCappedByStoredEntries(t *testing.T) {
	store := testAuditBackend(t, 3)
	for i := 0; i < 6; i++ {
		addAuditEntry(t, store, audit.Entry{Action: audit.ActionUpload, Success: true})
	}

	// Six events were written but only three are still stored: a user who never
	// opened the log must not see a larger count than the log can show.
	assertUnread(t, store, 1, 3)

	if err := store.MarkSeen(1); err != nil {
		t.Fatalf("mark seen: %v", err)
	}
	assertUnread(t, store, 1, 0)

	addAuditEntry(t, store, audit.Entry{Action: audit.ActionUpload, Success: true})
	assertUnread(t, store, 1, 1)
}

func TestAuditStoreSeenPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := storm.Open(path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	store := auditBackend{db: db, maxEntries: 100}
	addAuditEntry(t, store, audit.Entry{Action: audit.ActionUpload, Success: true})
	addAuditEntry(t, store, audit.Entry{Action: audit.ActionDownload, Success: true})

	if err := store.MarkSeen(7); err != nil {
		t.Fatalf("mark seen: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	reopened, err := storm.Open(path)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	reopenedStore := auditBackend{db: reopened, maxEntries: 100}
	assertUnread(t, reopenedStore, 7, 0)
	assertUnread(t, reopenedStore, 8, 2)
}

func assertUnread(t *testing.T, store audit.Store, userID uint, want int) {
	t.Helper()
	got, err := store.Unread(userID)
	if err != nil {
		t.Fatalf("unread user %d: %v", userID, err)
	}
	if got != want {
		t.Fatalf("unread user %d = %d, want %d", userID, got, want)
	}
}

func timePtr(value time.Time) *time.Time {
	return &value
}
