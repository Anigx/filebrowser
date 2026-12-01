package fbhttp

import (
	"crypto/sha256"
	"errors"
	"hash/maphash"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	keyChallengeLimit   = 1024
	keyProofTimeout     = time.Minute
	loginChallengeLimit = 8
	loginPeerLimit      = 2
	peerOverflowBuckets = 64
)

type keyChallenge struct {
	purpose, action, sessionID, keyID, label string
	actorID, targetID                        uint
	actorEpoch, targetEpoch                  uint64
	handle                                   []byte
	peer                                     string
	session                                  webauthn.SessionData
	expires                                  time.Time
}

type keyAttempt struct {
	num     int
	expires time.Time
}

type keyChallengeCache struct {
	mu             sync.Mutex
	entries        map[string]keyChallenge
	attempts       keyPeerAttempts
	lookupAttempts keyLoginAttempts
	loginAttempts  keyLoginAttempts
	now            func() time.Time
}

func newKeyChallengeCache() *keyChallengeCache {
	return &keyChallengeCache{
		entries: make(map[string]keyChallenge), attempts: newKeyPeerAttempts(), now: time.Now,
		lookupAttempts: newKeyLoginAttempts(), loginAttempts: newKeyLoginAttempts(),
	}
}

func (c *keyChallengeCache) put(state keyChallenge, ttl time.Duration) (string, error) {
	id, err := newSessionID()
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if state.purpose == "login" || len(c.entries) >= keyChallengeLimit {
		open, fromPeer := 0, 0
		var oldestID string
		var oldestExpiry time.Time
		for id, entry := range c.entries {
			if !now.Before(entry.expires) {
				delete(c.entries, id)
			} else if entry.purpose == "login" && entry.actorID == state.actorID {
				open++
				if entry.peer == state.peer {
					fromPeer++
					if oldestID == "" || entry.expires.Before(oldestExpiry) {
						oldestID, oldestExpiry = id, entry.expires
					}
				}
			}
		}
		// Retrying from the same peer only replaces that peer's own challenge.
		// A single peer must leave slots available to other peers of the account.
		if state.purpose == "login" && fromPeer >= loginPeerLimit {
			delete(c.entries, oldestID)
			open--
		}
		if len(c.entries) >= keyChallengeLimit || state.purpose == "login" && open >= loginChallengeLimit {
			return "", errKeyChallengeCapacity
		}
	}
	state.expires = now.Add(ttl)
	c.entries[id] = state
	return id, nil
}

var errKeyChallengeCapacity = errors.New("too many security-key requests")

func (c *keyChallengeCache) take(id string, match func(keyChallenge) bool) (keyChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state, ok := c.entries[id]
	if !ok {
		return keyChallenge{}, false
	}
	if !c.now().Before(state.expires) {
		delete(c.entries, id)
		return keyChallenge{}, false
	}
	if match != nil && !match(state) {
		return keyChallenge{}, false
	}
	delete(c.entries, id)
	return state, true
}

func (c *keyChallengeCache) allowAnonymous(peer string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.attempts.allow(peerIP(peer), c.now(), 60)
}

func peerIP(peer string) string {
	ip, _, err := net.SplitHostPort(peer)
	if err != nil {
		return peer
	}
	return ip
}

type keyLoginAttempts struct {
	peers keyPeerAttempts
	names map[string]keyAttempt
}

func newKeyLoginAttempts() keyLoginAttempts {
	return keyLoginAttempts{peers: newKeyPeerAttempts(), names: make(map[string]keyAttempt)}
}

type keyPeerAttempts struct {
	entries  map[string]keyAttempt
	overflow [peerOverflowBuckets]keyAttempt
	seed     maphash.Seed
}

func newKeyPeerAttempts() keyPeerAttempts {
	return keyPeerAttempts{entries: make(map[string]keyAttempt), seed: maphash.MakeSeed()}
}

func (p *keyPeerAttempts) allow(peer string, now time.Time, limit int) bool {
	allowed, full := allowKeyAttempt(p.entries, peer, now, limit)
	if !full {
		return allowed
	}
	// Bounded shared budgets leave capacity for untracked peers even when all
	// tracked slots are active. A new peer always maps to the same bucket.
	bucket := maphash.String(p.seed, peer) % peerOverflowBuckets
	return p.overflow[bucket].allow(now, limit/5)
}

func (c *keyChallengeCache) allowLookup(peer, username string) bool {
	return c.allowLoginAttempt(&c.lookupAttempts, peer, username)
}

func (c *keyChallengeCache) allowLogin(peer, username string) bool {
	return c.allowLoginAttempt(&c.loginAttempts, peer, username)
}

func (c *keyChallengeCache) allowLoginAttempt(attempts *keyLoginAttempts, peer, username string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !attempts.peers.allow(peerIP(peer), now, 10) {
		return false
	}
	// Empty raw input denotes no username. A supplied whitespace-only name
	// still has a budget, without changing how the name is looked up.
	if username == "" {
		return true
	}
	username = strings.ToLower(strings.TrimSpace(username))
	name := sha256.Sum256([]byte(username))
	allowed, full := allowKeyAttempt(attempts.names, string(name[:]), now, 20)
	return allowed || full
}

func allowKeyAttempt(attempts map[string]keyAttempt, name string, now time.Time, limit int) (allowed, full bool) {
	attempt := attempts[name]
	if !now.Before(attempt.expires) && len(attempts) >= keyChallengeLimit {
		for key, value := range attempts {
			if !now.Before(value.expires) {
				delete(attempts, key)
			}
		}
		if len(attempts) >= keyChallengeLimit {
			return false, true
		}
	}
	if !attempt.allow(now, limit) {
		return false, false
	}
	attempts[name] = attempt
	return true, false
}

func (a *keyAttempt) allow(now time.Time, limit int) bool {
	if !now.Before(a.expires) {
		*a = keyAttempt{expires: now.Add(time.Minute)}
	}
	if a.num >= limit {
		return false
	}
	a.num++
	return true
}
