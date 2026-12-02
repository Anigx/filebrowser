package fbhttp

import (
	"crypto/sha256"
	"hash/maphash"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	loginPeerAttempts   = 10
	loginNameAttempts   = 20
	attemptTableSize    = 1024
	peerOverflowBuckets = 64
)

type passwordLoginBudget struct {
	mu       sync.Mutex
	attempts loginAttempts
}

func (b *passwordLoginBudget) take(peer, username string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	if retryAt := b.attempts.peers.allow(peerIP(peer), now, loginPeerAttempts); !retryAt.IsZero() {
		return retryAt.Sub(now)
	}
	// Malformed requests have no decoded username but still spend peer budget.
	if username == "" {
		return 0
	}
	retryAt, _ := b.attempts.names.allow(loginNameKey(username), now, loginNameAttempts)
	if retryAt.IsZero() {
		return 0
	}
	return retryAt.Sub(now)
}

func (b *passwordLoginBudget) resetAccount(username string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.attempts.names, loginNameKey(username))
}

func loginNameKey(username string) string {
	name := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	return string(name[:])
}

func peerIP(peer string) string {
	ip, _, err := net.SplitHostPort(peer)
	if err != nil {
		return peer
	}
	return ip
}

type loginAttempts struct {
	peers peerAttempts
	names attemptTable
}

func newLoginAttempts() loginAttempts {
	return loginAttempts{peers: newPeerAttempts(), names: make(attemptTable)}
}

type peerAttempts struct {
	entries  attemptTable
	overflow [peerOverflowBuckets]attemptWindow
	seed     maphash.Seed
}

func newPeerAttempts() peerAttempts {
	return peerAttempts{entries: make(attemptTable), seed: maphash.MakeSeed()}
}

func (p *peerAttempts) allow(peer string, now time.Time, limit int) time.Time {
	retryAt, full := p.entries.allow(peer, now, limit)
	if !full {
		return retryAt
	}
	// A new peer always maps to the same shared overflow bucket.
	bucket := maphash.String(p.seed, peer) % peerOverflowBuckets
	return p.overflow[bucket].allow(now, limit/5)
}

type attemptTable map[string]attemptWindow

// allow records an attempt or returns the earliest time its window or a full
// table permits another attempt. The caller must hold the table's lock.
func (t attemptTable) allow(key string, now time.Time, limit int) (retryAt time.Time, full bool) {
	attempt, tracked := t[key]
	if !tracked && len(t) >= attemptTableSize {
		var earliest time.Time
		for key, value := range t {
			if !now.Before(value.expires) {
				delete(t, key)
			} else if earliest.IsZero() || value.expires.Before(earliest) {
				earliest = value.expires
			}
		}
		if len(t) >= attemptTableSize {
			return earliest, true
		}
	}
	retryAt = attempt.allow(now, limit)
	t[key] = attempt
	return retryAt, false
}

type attemptWindow struct {
	num     int
	expires time.Time
}

func (a *attemptWindow) allow(now time.Time, limit int) time.Time {
	if !now.Before(a.expires) {
		*a = attemptWindow{expires: now.Add(time.Minute)}
	}
	if a.num >= limit {
		return a.expires
	}
	a.num++
	return time.Time{}
}
