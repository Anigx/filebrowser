package fbhttp

import (
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tomasen/realip"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/users"
)

const (
	defaultAuditPageSize = 50
	maxAuditPageSize     = 100
	// User-Agent is operator-visible metadata, not something that needs the
	// full header. 256 runes is enough to identify a client.
	maxUserAgentRunes  = 256
	maxUserFilterRunes = 128
)

// truncateUserAgent shortens a User-Agent at a rune boundary so that storing
// it cannot fail on invalid UTF-8 or grow the record without bound.
func truncateUserAgent(userAgent string) string {
	userAgent = strings.TrimSpace(userAgent)
	if utf8.RuneCountInString(userAgent) <= maxUserAgentRunes {
		return userAgent
	}
	runes := []rune(userAgent)
	return string(runes[:maxUserAgentRunes])
}

// withAudit records one audit entry for a handler invocation. describe builds
// the action-specific fields; the actor, timing, client metadata and success
// flag are filled in here. Unauthenticated requests are not recorded by this
// wrapper (login failures are recorded explicitly).
func withAudit(describe func(*data, *http.Request) audit.Entry, fn handleFunc) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *data) (status int, err error) {
		defer func() {
			if d.audit == nil || d.user == nil {
				return
			}
			entry := describe(d, r)
			entry.Success = err == nil && status < http.StatusBadRequest
			d.recordEntry(r, entry, d.user)
		}()
		return fn(w, r, d)
	}
}

// recordEntry fills in shared metadata and queues the entry. The queue is
// non-blocking, so this never delays the handler's response.
func (d *data) recordEntry(r *http.Request, entry audit.Entry, actor *users.User) {
	if d.audit == nil {
		return
	}
	entry.Time = time.Now().UTC()
	if actor != nil {
		entry.Username = actor.Username
		entry.UserID = actor.ID
	}
	if entry.Method == "" {
		entry.Method = r.Method
	}
	if entry.RequestPath == "" {
		entry.RequestPath = requestPathWithPrefix(r.URL.Path, d.requestPrefix)
	}
	if entry.IP == "" {
		entry.IP = realip.FromRequest(r)
	}
	if entry.UserAgent == "" {
		entry.UserAgent = truncateUserAgent(r.UserAgent())
	}
	if entry.ShareID == "" {
		entry.ShareID = d.shareHash
	}
	d.audit.Record(&entry)
}

func int64Ptr(v int64) *int64 {
	return &v
}

// requestPathWithPrefix rebuilds the client-visible path for a handler whose
// route prefix was stripped before it ran.
func requestPathWithPrefix(path, prefix string) string {
	if prefix == "" || prefix == "/" {
		return path
	}
	return strings.TrimSuffix(prefix, "/") + "/" + strings.TrimPrefix(path, "/")
}

// describePathAudit describes an operation on r.URL.Path, optionally with a
// destination path.
func describePathAudit(action, destination string) func(*data, *http.Request) audit.Entry {
	return func(_ *data, r *http.Request) audit.Entry {
		return audit.Entry{
			Action:      action,
			Path:        slashClean(r.URL.Path),
			Destination: destination,
		}
	}
}

// describeDownload describes a raw download. File size is read after the
// response has been produced; for directory archives it stays unknown.
func describeDownload(d *data, r *http.Request) audit.Entry {
	entry := audit.Entry{Action: audit.ActionDownload, Path: slashClean(r.URL.Path)}
	if info, err := d.user.Fs.Stat(slashClean(r.URL.Path)); err == nil && info.Mode().IsRegular() {
		entry.Size = int64Ptr(info.Size())
	}
	return entry
}

// describePublicDownload describes a download served through a public share.
// The request path is share-relative, so the resolved file path is used
// instead and the wrapper fills in the share identifier.
func describePublicDownload(d *data, r *http.Request) audit.Entry {
	entry := audit.Entry{Action: audit.ActionDownload}
	if file, ok := d.raw.(*files.FileInfo); ok {
		entry.Path = file.Path
		if !file.IsDir {
			entry.Size = int64Ptr(file.Size)
		}
	} else {
		entry.Path = slashClean(r.URL.Path)
	}
	return entry
}

// auditUnreadResponse is returned by the unread and mark-seen endpoints.
type auditUnreadResponse struct {
	Unread int `json:"unread"`
}

var auditUnreadHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if d.store.Audit == nil {
		return http.StatusInternalServerError, nil
	}

	unread, err := d.store.Audit.Unread(d.user.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return renderJSON(w, r, auditUnreadResponse{Unread: unread})
})

// auditSeenHandler marks every entry currently stored as seen for the calling
// admin. Viewing the log is itself not audited, so it never counts as new.
var auditSeenHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if d.store.Audit == nil {
		return http.StatusInternalServerError, nil
	}

	if err := d.store.Audit.MarkSeen(d.user.ID); err != nil {
		return http.StatusInternalServerError, err
	}
	unread, err := d.store.Audit.Unread(d.user.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return renderJSON(w, r, auditUnreadResponse{Unread: unread})
})

var auditGetHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if d.store.Audit == nil {
		return http.StatusInternalServerError, nil
	}

	filter, ok := parseAuditFilter(r)
	if !ok {
		return http.StatusBadRequest, nil
	}

	page, err := d.store.Audit.List(filter)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	return renderJSON(w, r, page)
})

func parseAuditFilter(r *http.Request) (audit.Filter, bool) {
	query := r.URL.Query()
	filter := audit.Filter{
		Page:    1,
		PerPage: defaultAuditPageSize,
	}

	if raw := strings.TrimSpace(query.Get("page")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return filter, false
		}
		filter.Page = value
	}

	if raw := strings.TrimSpace(query.Get("per_page")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > maxAuditPageSize {
			return filter, false
		}
		filter.PerPage = value
	}

	filter.Query = strings.TrimSpace(query.Get("q"))
	if utf8.RuneCountInString(filter.Query) > audit.MaxQueryLength {
		return filter, false
	}

	if raw := strings.TrimSpace(query.Get("action")); raw != "" && !strings.EqualFold(raw, "all") {
		if !audit.ValidAction(raw) {
			return filter, false
		}
		filter.Action = strings.ToLower(raw)
	}

	if raw := strings.TrimSpace(query.Get("user")); raw != "" {
		if utf8.RuneCountInString(raw) > maxUserFilterRunes {
			return filter, false
		}
		if id, err := strconv.ParseUint(raw, 10, 32); err == nil {
			if id == 0 {
				return filter, false
			}
			filter.UserID = uint(id)
		} else {
			filter.Username = raw
		}
	}

	var err error
	filter.From, err = parseAuditTime(query.Get("from"), false)
	if err != nil {
		return filter, false
	}
	filter.To, err = parseAuditTime(query.Get("to"), true)
	if err != nil {
		return filter, false
	}
	if filter.From != nil && filter.To != nil && filter.From.After(*filter.To) {
		return filter, false
	}

	return filter, true
}

// parseAuditTime accepts RFC3339 timestamps and plain YYYY-MM-DD dates. A
// date-only "to" value covers the whole day in UTC.
func parseAuditTime(raw string, endOfDay bool) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	if value, err := time.Parse(time.RFC3339, raw); err == nil {
		value = value.UTC()
		return &value, nil
	}

	value, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return nil, err
	}
	if endOfDay {
		value = value.Add(24*time.Hour - time.Nanosecond)
	}
	value = value.UTC()
	return &value, nil
}
