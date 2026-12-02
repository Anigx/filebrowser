package fbhttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestWebAuthnChallengeLifecycle(t *testing.T) {
	now := time.Now()
	cache := newKeyChallengeCache()
	cache.now = func() time.Time { return now }
	state := keyChallenge{purpose: "register", actorID: 1, sessionID: "session"}
	id, err := cache.put(state, time.Minute)
	require.NoError(t, err)
	_, ok := cache.take(id, func(s keyChallenge) bool { return s.sessionID == "other" })
	require.False(t, ok)
	got, ok := cache.take(id, func(s keyChallenge) bool { return s.sessionID == "session" })
	require.True(t, ok)
	require.EqualValues(t, 1, got.actorID)
	_, ok = cache.take(id, nil)
	require.False(t, ok)
	id, err = cache.put(state, time.Minute)
	require.NoError(t, err)
	now = now.Add(time.Minute)
	_, ok = cache.take(id, nil)
	require.False(t, ok)
}

func TestWebAuthnLoginMethod(t *testing.T) {
	st := sessionTestStorage(t, []byte("test-webauthn-session"))
	set := &settings.Settings{
		AuthMethod: auth.MethodJSONAuth, Key: []byte("test-webauthn-session"),
		WebAuthnOrigin: "http://localhost:8000",
	}
	require.NoError(t, st.Settings.Save(set))
	var captchaCalls atomic.Int32
	captcha := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		captchaCalls.Add(1)
		_, _ = io.WriteString(w, `{"success":false}`)
	}))
	defer captcha.Close()
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{ReCaptcha: &auth.ReCaptcha{Host: captcha.URL, Secret: "test"}}))
	account, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	enrollTestKey(t, st, account)
	require.NoError(t, st.Users.Save(&users.User{Username: "password-user", Password: "pw"}))
	server := &settings.Server{Root: t.TempDir()}
	a := &securityKeyAuth{origin: set.WebAuthnOrigin, cache: newKeyChallengeCache()}
	method := handle(a.guard(a.loginMethod, false), "", st, server)
	call := func(handler http.Handler, path, ip, origin, contentType, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = ip
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("X-Forwarded-For", "192.0.2.200")
		handler.ServeHTTP(w, r)
		return w
	}
	lookup := func(ip, origin, body string) *httptest.ResponseRecorder {
		return call(method, "/", ip, origin, "application/json", body)
	}
	usernames := []string{"unknown", "password-user", "session-user"}
	for _, username := range usernames {
		response := lookup("192.0.2.1:123", set.WebAuthnOrigin, fmt.Sprintf(`{"username":%q}`, username))
		require.Equal(t, http.StatusOK, response.Code)
	}
	require.Empty(t, a.cache.entries)
	require.Zero(t, captchaCalls.Load())
	t.Run("enrollment does not change the response", func(t *testing.T) {
		handler, err := NewHandler(nil, nil, nil, st, server, fstest.MapFS{})
		require.NoError(t, err)
		const path = "/api/webauthn/login/method"
		getResponse := func(username string) *httptest.ResponseRecorder {
			body := fmt.Sprintf(`{"username":%q}`, username)
			return call(handler, path, "192.0.2.1:123", set.WebAuthnOrigin, "application/json", body)
		}
		wireResponse := func(response *httptest.ResponseRecorder) string {
			var wire bytes.Buffer
			_, err := fmt.Fprintf(&wire, "%d\r\n", response.Code)
			require.NoError(t, err)
			require.NoError(t, response.Result().Header.Write(&wire))
			wire.WriteString("\r\n")
			wire.Write(response.Body.Bytes())
			return wire.String()
		}
		first := getResponse(usernames[0])
		want := wireResponse(first)
		for _, username := range usernames[1:] {
			require.Equal(t, want, wireResponse(getResponse(username)), "response for %s", username)
		}
		require.Equal(t, http.StatusOK, first.Code)
		require.Equal(t, `{"method":"securityKey"}`, first.Body.String())
		require.Equal(t, "no-store", first.Header().Get("Cache-Control"))
		require.Equal(t, "application/json; charset=utf-8", first.Header().Get("Content-Type"))
		require.Empty(t, first.Result().Cookies())
	})
	require.Equal(t, http.StatusForbidden, lookup("192.0.2.1:123", "https://other.example", `{"username":"session-user"}`).Code)
	for _, invalid := range []string{
		`null`, `{}`, `{"username":"x","recaptcha":"not allowed"}`, `{"username":"x"} {}`,
		`{"username":"` + strings.Repeat("x", 257) + `"}`, `{"username":"x"}` + strings.Repeat(" ", 64<<10),
	} {
		response := lookup("192.0.2.1:123", "", invalid)
		require.Equal(t, http.StatusBadRequest, response.Code)
		require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	}
	require.Equal(t, http.StatusBadRequest, call(method, "/", "192.0.2.1:123", "", "text/plain", `{"username":"session-user"}`).Code)
	require.Equal(t, http.StatusTooManyRequests, lookup("192.0.2.1:456", "", `{"username":"session-user"}`).Code)
	require.Equal(t, http.StatusOK, lookup("192.0.2.2:123", "", `{"username":"session-user"}`).Code)

	handler, err := NewHandler(nil, nil, nil, st, server, fstest.MapFS{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, call(handler, "/api/webauthn/login/method", "192.0.2.1:123", "", "application/json", `{"username":"unknown"}`).Code)
	for range 10 {
		require.Equal(t, http.StatusForbidden, call(handler, "/api/login", "192.0.2.1:123", "https://other.example", "application/json", `{"username":"unknown"}`).Code)
	}
	require.Equal(t, http.StatusTooManyRequests, call(handler, "/api/login", "192.0.2.1:456", "", "application/json", `{"username":"unknown"}`).Code)
	require.Equal(t, http.StatusOK, call(handler, "/api/webauthn/login/method", "192.0.2.1:123", "", "application/json", `{"username":"unknown"}`).Code)
	require.Zero(t, captchaCalls.Load())

	// A separate non-WebAuthn database can start without the method route.
	plain := sessionTestStorage(t, set.Key)
	require.NoError(t, plain.Settings.Save(&settings.Settings{AuthMethod: auth.MethodJSONAuth, Key: set.Key}))
	withoutKeys, err := NewHandler(nil, nil, nil, plain, server, fstest.MapFS{})
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, call(withoutKeys, "/api/webauthn/login/method", "192.0.2.1:123", "", "application/json", `{"username":"unknown"}`).Code)
}

func TestWebAuthnLoginBudgets(t *testing.T) {
	cache := newKeyChallengeCache()
	passwords := passwordLoginBudget{attempts: newLoginAttempts()}
	now := time.Now()
	cache.now = func() time.Time { return now }
	for i := range 20 {
		peer := fmt.Sprintf("192.0.2.%d:123", i)
		require.True(t, cache.allowLookup(peer, " Alice "))
		require.Zero(t, passwords.take(peer, " Alice ", now))
	}
	require.False(t, cache.allowLookup("192.0.2.20:123", "alice"))
	require.Positive(t, passwords.take("192.0.2.20:123", "ALICE", now))
	for i := range attemptTableSize - 1 {
		require.True(t, cache.allowLookup(fmt.Sprintf("peer-%d", i/10), fmt.Sprintf("user-%d", i)))
	}
	require.Len(t, cache.lookupAttempts.names, attemptTableSize)
	require.True(t, cache.allowLookup("another-peer", "another-user"))
	require.Len(t, cache.lookupAttempts.names, attemptTableSize)

	challenge := keyChallenge{purpose: "login", actorID: 1, peer: "peer"}
	first, err := cache.put(challenge, time.Minute)
	require.NoError(t, err)
	now = now.Add(time.Second)
	for range loginChallengeLimit {
		_, err := cache.put(challenge, time.Minute)
		require.NoError(t, err)
	}
	_, ok := cache.take(first, nil)
	require.False(t, ok)
	require.Len(t, cache.entries, loginPeerLimit)
	for i := range loginChallengeLimit - loginPeerLimit {
		_, err := cache.put(keyChallenge{purpose: "login", actorID: 1, peer: fmt.Sprintf("other-%d", i)}, time.Minute)
		require.NoError(t, err)
	}
	_, err = cache.put(keyChallenge{purpose: "login", actorID: 1, peer: "extra-peer"}, time.Minute)
	require.ErrorIs(t, err, errKeyChallengeCapacity)
	_, err = cache.put(keyChallenge{purpose: "login", actorID: 2}, time.Minute)
	require.NoError(t, err)
	now = now.Add(time.Minute)
	_, err = cache.put(challenge, time.Minute)
	require.NoError(t, err)
	require.Len(t, cache.entries, 1)
	require.True(t, cache.allowLookup("192.0.2.20:123", "alice"))
	require.Zero(t, passwords.take("192.0.2.20:123", "alice", now))
}

func TestWebAuthnPeerRateLimitOverflow(t *testing.T) {
	cache := newKeyChallengeCache()
	passwords := passwordLoginBudget{attempts: newLoginAttempts()}
	now := time.Now()
	cache.now = func() time.Time { return now }
	for _, tt := range []struct {
		name  string
		rate  *peerAttempts
		allow func(string) bool
		limit int
	}{
		{"lookup", &cache.lookupAttempts.peers, func(peer string) bool { return cache.allowLookup(peer, "") }, 10},
		{"password", &passwords.attempts.peers, func(peer string) bool { return passwords.take(peer, "", now) == 0 }, 10},
		{"ceremony", &cache.attempts, cache.allowAnonymous, 60},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for i := range attemptTableSize {
				require.True(t, tt.allow(fmt.Sprintf("peer-%d", i)))
			}
			for range tt.limit / 5 {
				require.True(t, tt.allow("new-peer"))
			}
			require.False(t, tt.allow("new-peer"))
			require.Len(t, tt.rate.entries, attemptTableSize)
			for range tt.limit - 1 {
				require.True(t, tt.allow("peer-0"))
			}
			require.False(t, tt.allow("peer-0"))
			now = now.Add(time.Minute)
			require.True(t, tt.allow("new-peer"))
			require.Len(t, tt.rate.entries, 1)
		})
	}
}

func TestWebAuthnWhitespaceUsernameBudget(t *testing.T) {
	cache := newKeyChallengeCache()
	passwords := passwordLoginBudget{attempts: newLoginAttempts()}
	allowPassword := func(peer, name string) bool { return passwords.take(peer, name, time.Now()) == 0 }
	for _, allow := range []func(string, string) bool{cache.allowLookup, allowPassword} {
		for i := range 20 {
			require.True(t, allow(fmt.Sprintf("peer-%d", i), " \t"))
		}
		require.False(t, allow("new-peer", "  "))
		require.True(t, allow("new-peer", ""))
		require.True(t, allow("new-peer", "alice"))
	}
}

func TestWebAuthnSetFallbackPassword(t *testing.T) {
	st := sessionTestStorage(t, []byte("test-webauthn-session"))
	set := &settings.Settings{AuthMethod: auth.MethodJSONAuth, Key: []byte("test-webauthn-session"), MinimumPasswordLength: 8}
	require.NoError(t, st.Settings.Save(set))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	actor, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	actor.Password, err = users.HashPwd("initial-fallback")
	require.NoError(t, err)
	actor.Perm.Admin = true
	require.NoError(t, st.Users.Update(actor))
	enrollTestKey(t, st, actor)
	target := &users.User{Username: "target", Password: actor.Password}
	require.NoError(t, st.Users.Save(target))
	enrollTestKey(t, st, target)

	a := &securityKeyAuth{origin: "http://localhost:8000", cache: newKeyChallengeCache()}
	server := &settings.Server{Root: t.TempDir()}
	auditRecorder := audit.NewRecorder(st.Audit)
	t.Cleanup(auditRecorder.Close)
	call := func(fn handleFunc, token, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
		r.Header.Set("X-Auth", token)
		r.Header.Set("Content-Type", "application/json")
		handle(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
			d.keyAuth = a
			return fn(w, r, d)
		}, "", st, server, auditRecorder).ServeHTTP(w, r)
		return w
	}
	login := func(username, password string) *httptest.ResponseRecorder {
		return call(loginHandler(time.Hour), "", `{"username":"`+username+`","password":"`+password+`"}`)
	}
	unknown := login("missing", "initial-fallback")
	require.Equal(t, http.StatusForbidden, unknown.Code)
	require.Empty(t, unknown.Result().Cookies())
	plain := &users.User{Username: "password-only", Password: actor.Password}
	require.NoError(t, st.Users.Save(plain))
	for _, response := range []*httptest.ResponseRecorder{
		login(target.Username, "initial-fallback"),
		login(target.Username, "wrong-password"),
		login(plain.Username, "wrong-password"),
	} {
		require.Equal(t, unknown.Code, response.Code)
		require.Equal(t, unknown.Body.String(), response.Body.String())
		require.Equal(t, unknown.Result().Header, response.Result().Header)
	}
	issueToken := func(id uint) string {
		user, err := st.Users.Get("", false, id)
		require.NoError(t, err)
		require.True(t, user.RequireSecurityKey)
		w := httptest.NewRecorder()
		status, err := printToken(w, &data{store: st, settings: set}, user, time.Hour, "")
		require.NoError(t, err)
		require.Zero(t, status)
		return w.Body.String()
	}
	signedIn, targetLogin := issueToken(actor.ID), issueToken(target.ID)
	var sessionID string
	protected := withUser(func(_ http.ResponseWriter, _ *http.Request, d *data) (int, error) {
		sessionID = d.sessionID
		return http.StatusNoContent, nil
	})
	require.Equal(t, http.StatusNoContent, call(protected, signedIn, "").Code)
	actorState, err := st.SecurityKeys.Get(actor.ID)
	require.NoError(t, err)
	change := a.guard(withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		d.raw = target.ID
		return a.setFallbackPassword(w, r, d)
	}), false)
	submit := func(proof, password string) *httptest.ResponseRecorder {
		return call(change, signedIn, `{"proof":"`+proof+`","newPassword":"`+password+`"}`)
	}
	mint := func(action string, epoch uint64) string {
		proof, err := a.cache.put(keyChallenge{
			purpose: "proof", action: action, actorID: actor.ID, actorEpoch: actorState.Epoch,
			sessionID: sessionID, targetID: target.ID, targetEpoch: epoch,
		}, keyProofTimeout)
		require.NoError(t, err)
		return proof
	}
	require.Equal(t, http.StatusForbidden, submit("", "next-fallback").Code)
	require.Equal(t, http.StatusForbidden, submit(mint("reset-keys", 1), "next-fallback").Code)
	require.Equal(t, http.StatusConflict, submit(mint("set-fallback-password", 0), "next-fallback").Code)
	require.Equal(t, http.StatusBadRequest, submit(mint("set-fallback-password", 1), "short").Code)
	proof := mint("set-fallback-password", 1)
	result := submit(proof, "next-fallback")
	require.Equal(t, http.StatusNoContent, result.Code)
	require.Equal(t, "no-store", result.Header().Get("Cache-Control"))
	require.Equal(t, http.StatusForbidden, submit(proof, "another-fallback").Code)
	require.Equal(t, http.StatusUnauthorized, call(protected, targetLogin, "").Code)
	require.Equal(t, http.StatusForbidden, login(target.Username, "initial-fallback").Code)
	require.Equal(t, http.StatusForbidden, login(target.Username, "next-fallback").Code)
	state, err := st.SecurityKeys.Get(target.ID)
	require.NoError(t, err)
	require.True(t, state.PasswordFallback)
	require.Empty(t, state.RetiredHash)
	require.Len(t, state.Keys, 1)
	require.EqualValues(t, 2, state.Epoch)

	updatePolicy := func(token, proof string, id uint, requireKey bool) int {
		body := fmt.Sprintf(`{"what":"user","which":["requireSecurityKey"],"data":{"id":%d,"requireSecurityKey":%t},"proof":%q,"current_password":"next-fallback"}`,
			id, requireKey, proof)
		return call(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
			r.Method = http.MethodPut
			r = mux.SetURLVars(r, map[string]string{"id": fmt.Sprint(id)})
			return userPutHandler(w, r, d)
		}, token, body).Code
	}
	targetLogin = issueToken(target.ID)
	require.Equal(t, http.StatusForbidden, updatePolicy(targetLogin, "", target.ID, false))
	require.Equal(t, http.StatusForbidden, updatePolicy(targetLogin, "", actor.ID, false))
	require.Equal(t, http.StatusForbidden, updatePolicy(signedIn, "", target.ID, false))
	require.Equal(t, http.StatusForbidden, updatePolicy(signedIn, mint("update-user", 2), target.ID, false))
	require.Equal(t, http.StatusOK, updatePolicy(signedIn, mint("update-key-requirement", 2), target.ID, false))
	require.Equal(t, http.StatusUnauthorized, call(protected, targetLogin, "").Code)
	require.Equal(t, http.StatusOK, login(target.Username, "next-fallback").Code)
	require.Equal(t, http.StatusForbidden, login(target.Username, "initial-fallback").Code)
	auditRecorder.Close()
	page, err := st.Audit.List(audit.Filter{Action: audit.ActionUserUpdate})
	require.NoError(t, err)
	require.Len(t, page.Entries, 1)
	require.True(t, page.Entries[0].Success)
	require.Equal(t, actor.ID, page.Entries[0].UserID)
	require.Equal(t, target.Username, page.Entries[0].Path)
	require.Equal(t, "allow-password-login", page.Entries[0].Destination)
}

func enrollTestKey(t *testing.T, st *storage.Storage, user *users.User) {
	t.Helper()
	require.NoError(t, st.SecurityKeys.Change(user.ID, user.SessionVersion, func(_ *users.User, state *users.SecurityState) error {
		state.Handle = make([]byte, 32)
		state.Keys = []users.SecurityKey{{Credential: webauthn.Credential{ID: []byte("key"), PublicKey: []byte("pub")}}}
		return nil
	}))
}

func TestWebAuthnProofBoundToActionTargetAndSession(t *testing.T) {
	a := &securityKeyAuth{cache: newKeyChallengeCache()}
	password, err := users.HashPwd("fallback-password")
	require.NoError(t, err)
	d := &data{user: &users.User{ID: 1, HasSecurityKeys: true, Password: password, SessionVersion: 3, Perm: users.Permissions{Admin: true}}, sessionID: "current"}
	require.False(t, a.fresh(d, keyAction{Action: "reset-keys", TargetID: 2}, 5, "fallback-password", ""))
	proof, err := a.cache.put(keyChallenge{
		purpose: "proof", action: "reset-keys", actorID: 1, actorEpoch: 3, targetID: 2, targetEpoch: 5, sessionID: "current",
	}, time.Minute)
	require.NoError(t, err)
	require.False(t, a.fresh(d, keyAction{Action: "update-user", TargetID: 2}, 5, "", proof))
	require.False(t, a.fresh(d, keyAction{Action: "reset-keys", TargetID: 3}, 5, "", proof))
	require.False(t, a.fresh(d, keyAction{Action: "reset-keys", TargetID: 2}, 6, "", proof))
	d.sessionID = "rotated"
	require.False(t, a.fresh(d, keyAction{Action: "reset-keys", TargetID: 2}, 5, "", proof))
	d.sessionID = "current"
	op := keyAction{Action: "reset-keys", TargetID: 2}
	require.True(t, a.fresh(d, op, 5, "", proof))
	require.False(t, a.fresh(d, op, 5, "", proof))
}

func TestWebAuthnLoginAuthorization(t *testing.T) {
	st := sessionTestStorage(t, []byte("test-webauthn-session"))
	require.NoError(t, st.Settings.Save(&settings.Settings{
		AuthMethod: auth.MethodJSONAuth, Key: []byte("test-webauthn-session"),
		WebAuthnOrigin: "http://localhost:8000",
	}))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	require.NoError(t, st.SecurityKeys.Change(1, 0, func(_ *users.User, state *users.SecurityState) error {
		state.Handle = make([]byte, 32)
		state.Keys = []users.SecurityKey{{Credential: webauthn.Credential{ID: []byte("key"), PublicKey: []byte("pub")}}}
		return nil
	}))
	account, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	require.False(t, account.KeyOnly)
	require.True(t, account.HasSecurityKeys)
	handler, err := NewHandler(nil, nil, nil, st, &settings.Server{Root: t.TempDir()}, fstest.MapFS{})
	require.NoError(t, err)
	call := func(path, origin, peer string, payload any) *httptest.ResponseRecorder {
		body, err := json.Marshal(payload)
		require.NoError(t, err)
		r := httptest.NewRequest(http.MethodPost, "http://localhost:8000/api/webauthn/login/"+path, bytes.NewReader(body))
		r.RemoteAddr = peer
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	payload := map[string]string{"username": "session-user"}
	require.Equal(t, http.StatusForbidden, call("start", "https://other.example", "192.0.2.1:123", payload).Code)
	for i := range loginChallengeLimit {
		require.Equal(t, http.StatusOK, call("start", "http://localhost:8000", fmt.Sprintf("192.0.2.1:%d", 100+i), payload).Code)
	}
	start := call("start", "http://localhost:8000", "192.0.2.2:123", payload)
	require.Equal(t, http.StatusOK, start.Code)
	require.Equal(t, "no-store", start.Header().Get("Cache-Control"))
	var ceremony struct{ ID string }
	require.NoError(t, json.Unmarshal(start.Body.Bytes(), &ceremony))
	finish := map[string]any{"id": ceremony.ID, "credential": map[string]string{"type": "public-key"}}
	require.Equal(t, http.StatusForbidden, call("finish", "http://localhost:8000", "192.0.2.2:456", finish).Code)
	require.Equal(t, http.StatusForbidden, call("finish", "http://localhost:8000", "192.0.2.2:456", finish).Code)
}

func TestWebAuthnCredentialManagement(t *testing.T) {
	st := sessionTestStorage(t, []byte("test-webauthn-session"))
	require.NoError(t, st.Settings.Save(&settings.Settings{
		AuthMethod: auth.MethodJSONAuth, Key: []byte("test-webauthn-session"),
		WebAuthnOrigin: "http://localhost:8000", MinimumPasswordLength: 8,
	}))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	admin, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	admin.Password, err = users.HashPwd("admin-current-password")
	require.NoError(t, err)
	admin.Perm.Admin = true
	require.NoError(t, st.Users.Update(admin))
	retired, err := users.HashPwd("target-retired-password")
	require.NoError(t, err)
	target := &users.User{Username: "target", Password: retired, LockPassword: true}
	require.NoError(t, st.Users.Save(target))
	require.NoError(t, st.SecurityKeys.Change(target.ID, 0, func(_ *users.User, state *users.SecurityState) error {
		state.Handle = make([]byte, 32)
		state.Keys = []users.SecurityKey{{Credential: webauthn.Credential{ID: []byte("key"), PublicKey: []byte("pub")}}}
		return nil
	}))
	handler, err := NewHandler(nil, nil, nil, st, &settings.Server{Root: t.TempDir()}, fstest.MapFS{})
	require.NoError(t, err)
	signIn := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"session-user","password":"admin-current-password"}`))
	login := httptest.NewRecorder()
	handler.ServeHTTP(login, signIn)
	require.Equal(t, http.StatusOK, login.Code)
	call := func(payload string) int {
		r := httptest.NewRequest(http.MethodPost, "/api/webauthn/users/2/remove", bytes.NewBufferString(payload))
		r.Header.Set("X-Auth", login.Body.String())
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	require.Equal(t, http.StatusForbidden, call(`{"newPassword":"target-new-password"}`))
	require.Equal(t, http.StatusBadRequest, call(`{"keyID":"a2V5","currentPassword":"admin-current-password"}`))

	r := httptest.NewRequest(http.MethodPut, "/api/users/2", strings.NewReader(
		`{"what":"user","which":["password"],"data":{"id":2,"password":"target-new-password"},"current_password":"admin-current-password"}`))
	r.Header.Set("X-Auth", login.Body.String())
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	require.Equal(t, http.StatusForbidden, w.Code)

	require.Equal(t, http.StatusNoContent, call(`{"currentPassword":"admin-current-password"}`))
	recovered, err := st.Users.Get("", false, target.ID)
	require.NoError(t, err)
	require.False(t, recovered.KeyOnly)
	require.False(t, recovered.HasSecurityKeys)
	require.True(t, users.CheckPwd("target-retired-password", recovered.Password))
}
