package fbhttp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	shareDownloadTTL      = time.Minute
	shareDownloadLimit    = 1024
	shareDownloadRetryTTL = time.Hour
	shareTicketParam      = "ticket"
)

type shareDownloadGrant struct {
	target  [sha256.Size]byte
	expires time.Time
}

// Each router keeps a bounded set of outstanding grants. A restart invalidates
// outstanding URLs, and checking and consuming a grant is atomic.
type shareDownloads struct {
	mu     sync.Mutex
	grants map[string]shareDownloadGrant
	now    func() time.Time
}

func newShareDownloads() *shareDownloads {
	return &shareDownloads{grants: make(map[string]shareDownloadGrant), now: time.Now}
}

func shareDownloadTarget(r *http.Request, hash, path string) [sha256.Size]byte {
	query := r.URL.Query()
	query.Del(shareTicketParam)
	// Bind archive selections and inline/attachment mode as well as the
	// canonical path. Quote the fields so separators in filenames are harmless.
	return sha256.Sum256(fmt.Appendf(nil, "%q %q %q", hash, path, query.Encode()))
}

func (s *shareDownloads) issue(target [sha256.Size]byte) (string, int, error) {
	ticket, err := newSessionID()
	if err != nil {
		return "", http.StatusInternalServerError, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.grants) >= shareDownloadLimit {
		for id, grant := range s.grants {
			if !now.Before(grant.expires) {
				delete(s.grants, id)
			}
		}
		if len(s.grants) >= shareDownloadLimit {
			return "", http.StatusTooManyRequests, nil
		}
	}
	s.grants[ticket] = shareDownloadGrant{target: target, expires: now.Add(shareDownloadTTL)}
	return ticket, 0, nil
}

func (s *shareDownloads) take(ticket string, target [sha256.Size]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	grant, ok := s.grants[ticket]
	if !ok {
		return false
	}
	if !s.now().Before(grant.expires) {
		delete(s.grants, ticket)
		return false
	}
	if grant.target != target {
		return false
	}
	delete(s.grants, ticket)
	return true
}

func (s *shareDownloads) issueHandler(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	w.Header().Set("Cache-Control", "no-store")
	hash, path := ifPathWithName(r)
	link, err := d.store.Share.GetByHash(hash)
	if err != nil {
		return errToStatus(err), err
	}
	if link.PasswordHash == "" {
		return http.StatusBadRequest, nil
	}
	if status, err := authenticateSharePassword(r, link); status != 0 || err != nil {
		return status, err
	}
	ticket, status, err := s.issue(shareDownloadTarget(r, hash, path))
	if status != 0 || err != nil {
		return status, err
	}
	return renderJSON(w, r, struct {
		Ticket string `json:"ticket"`
	}{ticket})
}

func shareDownloadRetryMAC(key []byte, ticket, expires string, target [sha256.Size]byte) []byte {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "filebrowser-share-download-retry-v1:%s:%s:%x", ticket, expires, target)
	return mac.Sum(nil)
}

// Browsers can reopen a file for later byte ranges (e.g. media seeking). A
// successful redemption grants that browser a separate, HttpOnly proof for
// range requests only, so a copied URL alone cannot replay the grant.
func (s *shareDownloads) setRetryCookie(w http.ResponseWriter, r *http.Request, d *data) {
	if len(d.settings.Key) == 0 {
		return
	}
	expires := strconv.FormatInt(s.now().Add(shareDownloadRetryTTL).Unix(), 10)
	ticket := d.shareDownloadTicket
	proof := shareDownloadRetryMAC(d.settings.Key, ticket, expires, d.shareDownloadTarget)
	http.SetCookie(w, &http.Cookie{
		Name:     "fb-share-" + ticket,
		Value:    expires + "." + base64.RawURLEncoding.EncodeToString(proof),
		Path:     d.server.BaseURL + d.requestPrefix + r.URL.EscapedPath(),
		MaxAge:   int(shareDownloadRetryTTL / time.Second),
		HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *shareDownloads) allowRetry(r *http.Request, key []byte, ticket string, target [sha256.Size]byte) bool {
	if !strings.HasPrefix(r.Header.Get("Range"), "bytes=") || len(key) == 0 {
		return false
	}
	cookie, err := r.Cookie("fb-share-" + ticket)
	if err != nil {
		return false
	}
	expires, proof, _ := strings.Cut(cookie.Value, ".")
	deadline, err := strconv.ParseInt(expires, 10, 64)
	if err != nil || s.now().Unix() >= deadline {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof)
	return err == nil && hmac.Equal(signature, shareDownloadRetryMAC(key, ticket, expires, target))
}
