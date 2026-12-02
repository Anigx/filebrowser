// Package audit defines the audit log entry model, filters and storage
// contract used to record security-relevant file operations.
package audit

import (
	"strings"
	"time"
)

// Audit actions. They are stored verbatim and shown by the frontend.
const (
	ActionLogin      = "login"
	ActionLogout     = "logout"
	ActionUpload     = "upload"
	ActionDownload   = "download"
	ActionMkdir      = "mkdir"
	ActionRename     = "rename"
	ActionCopy       = "copy"
	ActionDelete     = "delete"
	ActionUserUpdate = "user-update"
)

// DefaultMaxEntries bounds the number of stored entries. Older entries are
// pruned first so the Bolt database cannot grow without limit.
const DefaultMaxEntries = 50000

// MaxQueryLength bounds the free-text search input accepted by the API.
const MaxQueryLength = 200

// Entry is one audit log record. Timestamps are always UTC.
type Entry struct {
	ID          uint64    `json:"id"`
	Time        time.Time `json:"time"`
	Action      string    `json:"action"`
	Username    string    `json:"username"`
	UserID      uint      `json:"userId"`
	Path        string    `json:"path"`
	Destination string    `json:"destination,omitempty"`
	Size        *int64    `json:"size,omitempty"`
	IP          string    `json:"ip"`
	UserAgent   string    `json:"userAgent"`
	Method      string    `json:"method"`
	RequestPath string    `json:"requestPath"`
	Success     bool      `json:"success"`
	ShareID     string    `json:"shareId,omitempty"`
}

// Filter selects audit entries for a newest-first page. Page is 1-based.
type Filter struct {
	Query    string
	Action   string
	UserID   uint
	Username string
	From     *time.Time
	To       *time.Time
	Page     int
	PerPage  int
}

// Page is one newest-first page of audit entries.
type Page struct {
	Total   int      `json:"total"`
	Page    int      `json:"page"`
	PerPage int      `json:"per_page"`
	Entries []*Entry `json:"entries"`
}

// Matches reports whether an entry satisfies the non-paging parts of the
// filter. The free-text query matches username, action, both paths, client IP
// and User-Agent, case-insensitively.
func (f Filter) Matches(e *Entry) bool {
	if f.Action != "" && !strings.EqualFold(e.Action, f.Action) {
		return false
	}
	if f.UserID != 0 && e.UserID != f.UserID {
		return false
	}
	if f.Username != "" && !strings.EqualFold(e.Username, f.Username) {
		return false
	}
	if f.From != nil && e.Time.Before(*f.From) {
		return false
	}
	if f.To != nil && e.Time.After(*f.To) {
		return false
	}
	if f.Query == "" {
		return true
	}

	q := strings.ToLower(f.Query)
	return strings.Contains(strings.ToLower(e.Username), q) ||
		strings.Contains(strings.ToLower(e.Action), q) ||
		strings.Contains(strings.ToLower(e.Path), q) ||
		strings.Contains(strings.ToLower(e.Destination), q) ||
		strings.Contains(strings.ToLower(e.IP), q) ||
		strings.Contains(strings.ToLower(e.UserAgent), q)
}

// ValidAction reports whether action is a known audit action.
func ValidAction(action string) bool {
	switch action {
	case ActionLogin, ActionLogout, ActionUpload, ActionDownload,
		ActionMkdir, ActionRename, ActionCopy, ActionDelete, ActionUserUpdate:
		return true
	default:
		return false
	}
}

// Store persists audit entries.
type Store interface {
	Add(entry *Entry) error
	List(filter Filter) (*Page, error)
	// ForEach walks every entry matching filter in newest-first order. It is
	// used for streaming exports and returns the callback's first error.
	ForEach(filter Filter, fn func(*Entry) error) error
	// Unread reports how many stored entries userID has not seen yet.
	Unread(userID uint) (int, error)
	// MarkSeen records that userID has seen every entry currently stored.
	MarkSeen(userID uint) error
}
