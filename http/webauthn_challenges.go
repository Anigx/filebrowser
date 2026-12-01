package fbhttp

import (
	"crypto/sha256"
	"errors"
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
)

type keyChallenge struct {
	purpose, action, sessionID, keyID, label string
	actorID, targetID                        uint
	actorEpoch, targetEpoch                  uint64
	handle                                   []byte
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
	attempts       map[string]keyAttempt
	lookupAttempts keyLoginAttempts
	loginAttempts  keyLoginAttempts
	now            func() time.Time
}

func newKeyChallengeCache() *keyChallengeCache {
	return &keyChallengeCache{
		entries: make(map[string]keyChallenge), attempts: make(map[string]keyAttempt), now: time.Now,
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
		open := 0
		for id, entry := range c.entries {
			if !now.Before(entry.expires) {
				delete(c.entries, id)
			} else if entry.purpose == "login" && entry.actorID == state.actorID {
				open++
			}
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
	allowed, _ := allowKeyAttempt(c.attempts, peerIP(peer), c.now(), 60)
	return allowed
}

func peerIP(peer string) string {
	ip, _, err := net.SplitHostPort(peer)
	if err != nil {
		return peer
	}
	return ip
}

type keyLoginAttempts struct {
	peers map[string]keyAttempt
	names map[string]keyAttempt
}

func newKeyLoginAttempts() keyLoginAttempts {
	return keyLoginAttempts{peers: make(map[string]keyAttempt), names: make(map[string]keyAttempt)}
}

func (c *keyChallengeCache) allowLookup(peer, username string) bool {
	return c.allowLoginAttempt(c.lookupAttempts, peer, username)
}

func (c *keyChallengeCache) allowLogin(peer, username string) bool {
	return c.allowLoginAttempt(c.loginAttempts, peer, username)
}

func (c *keyChallengeCache) allowLoginAttempt(attempts keyLoginAttempts, peer, username string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if allowed, _ := allowKeyAttempt(attempts.peers, peerIP(peer), now, 10); !allowed {
		return false
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return true
	}
	name := sha256.Sum256([]byte(username))
	allowed, full := allowKeyAttempt(attempts.names, string(name[:]), now, 20)
	return allowed || full
}

func allowKeyAttempt(attempts map[string]keyAttempt, name string, now time.Time, limit int) (allowed, full bool) {
	attempt := attempts[name]
	if !now.Before(attempt.expires) {
		if len(attempts) >= keyChallengeLimit {
			for key, value := range attempts {
				if !now.Before(value.expires) {
					delete(attempts, key)
				}
			}
			if len(attempts) >= keyChallengeLimit {
				return false, true
			}
		}
		attempt = keyAttempt{expires: now.Add(time.Minute)}
	}
	if attempt.num >= limit {
		return false, false
	}
	attempt.num++
	attempts[name] = attempt
	return true, false
}
