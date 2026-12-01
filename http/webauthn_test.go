package fbhttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"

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
	call := func(fn handleFunc, token, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
		r.Header.Set("X-Auth", token)
		r.Header.Set("Content-Type", "application/json")
		handle(fn, "", st, server).ServeHTTP(w, r)
		return w
	}
	login := func(username, password string) *httptest.ResponseRecorder {
		return call(loginHandler(time.Hour), "", `{"username":"`+username+`","password":"`+password+`"}`)
	}
	signedIn := login(actor.Username, "initial-fallback")
	require.Equal(t, http.StatusOK, signedIn.Code)
	targetLogin := login(target.Username, "initial-fallback")
	require.Equal(t, http.StatusOK, targetLogin.Code)
	var sessionID string
	protected := withUser(func(_ http.ResponseWriter, _ *http.Request, d *data) (int, error) {
		sessionID = d.sessionID
		return http.StatusNoContent, nil
	})
	require.Equal(t, http.StatusNoContent, call(protected, signedIn.Body.String(), "").Code)
	actorState, err := st.SecurityKeys.Get(actor.ID)
	require.NoError(t, err)
	change := a.guard(withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		d.raw = target.ID
		return a.setFallbackPassword(w, r, d)
	}), false)
	submit := func(proof, password string) *httptest.ResponseRecorder {
		return call(change, signedIn.Body.String(), `{"proof":"`+proof+`","newPassword":"`+password+`"}`)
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
	require.Equal(t, http.StatusUnauthorized, call(protected, targetLogin.Body.String(), "").Code)
	require.Equal(t, http.StatusForbidden, login(target.Username, "initial-fallback").Code)
	require.Equal(t, http.StatusOK, login(target.Username, "next-fallback").Code)
	state, err := st.SecurityKeys.Get(target.ID)
	require.NoError(t, err)
	require.True(t, state.PasswordFallback)
	require.Empty(t, state.RetiredHash)
	require.Len(t, state.Keys, 1)
	require.EqualValues(t, 2, state.Epoch)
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
	call := func(path, origin string, payload any) *httptest.ResponseRecorder {
		body, err := json.Marshal(payload)
		require.NoError(t, err)
		r := httptest.NewRequest(http.MethodPost, "http://localhost:8000/api/webauthn/login/"+path, bytes.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	require.Equal(t, http.StatusForbidden, call("start", "https://other.example", map[string]string{"username": "session-user"}).Code)
	start := call("start", "http://localhost:8000", map[string]string{"username": "session-user"})
	require.Equal(t, http.StatusOK, start.Code)
	require.Equal(t, "no-store", start.Header().Get("Cache-Control"))
	var ceremony struct{ ID string }
	require.NoError(t, json.Unmarshal(start.Body.Bytes(), &ceremony))
	finish := map[string]any{"id": ceremony.ID, "credential": map[string]string{"type": "public-key"}}
	require.Equal(t, http.StatusForbidden, call("finish", "http://localhost:8000", finish).Code)
	require.Equal(t, http.StatusForbidden, call("finish", "http://localhost:8000", finish).Code)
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
	require.Equal(t, http.StatusNoContent, call(`{"currentPassword":"admin-current-password"}`))
	recovered, err := st.Users.Get("", false, target.ID)
	require.NoError(t, err)
	require.False(t, recovered.KeyOnly)
	require.False(t, recovered.HasSecurityKeys)
	require.True(t, users.CheckPwd("target-retired-password", recovered.Password))
}
