package fbhttp

import (
	"errors"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	keyChallengeLimit   = 1024
	keyProofTimeout     = time.Minute
	loginChallengeLimit = 8
	loginPeerLimit      = 2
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

type keyChallengeCache struct {
	mu             sync.Mutex
	entries        map[string]keyChallenge
	attempts       peerAttempts
	lookupAttempts loginAttempts
	now            func() time.Time
}

func newKeyChallengeCache() *keyChallengeCache {
	return &keyChallengeCache{
		entries: make(map[string]keyChallenge), attempts: newPeerAttempts(), now: time.Now,
		lookupAttempts: newLoginAttempts(),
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
			} else if entry.purpose == "login" &&
				(state.actorID != 0 && entry.actorID == state.actorID ||
					state.actorID == 0 && entry.peer == state.peer) {
				// Usernameless start has no account yet, so its per-account
				// challenge budget is applied per peer instead.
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
	return c.attempts.allow(peerIP(peer), c.now(), 60).IsZero()
}

func (c *keyChallengeCache) allowLookup(peer, username string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !c.lookupAttempts.peers.allow(peerIP(peer), now, loginPeerAttempts).IsZero() {
		return false
	}
	if username == "" {
		return true
	}
	retryAt, full := c.lookupAttempts.names.allow(loginNameKey(username), now, loginNameAttempts)
	return retryAt.IsZero() || full
}
