package fbhttp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/asdine/storm/v3"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"
	bbolt "go.etcd.io/bbolt"

	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

func webauthnTestHandler(t *testing.T) (http.Handler, *storage.Storage, *settings.Settings, *settings.Server) {
	t.Helper()
	handler, st, set, server, _ := webauthnTestHandlerWithDB(t)
	return handler, st, set, server
}

func webauthnTestHandlerWithDB(t *testing.T) (http.Handler, *storage.Storage, *settings.Settings, *settings.Server, *storm.DB) {
	t.Helper()
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st, err := bolt.NewStorage(db)
	require.NoError(t, err)
	require.NoError(t, st.Settings.Save(&settings.Settings{Key: []byte("test-webauthn-session")}))
	require.NoError(t, st.Users.Save(&users.User{Username: "session-user", Password: "pw"}))
	set := &settings.Settings{
		AuthMethod: auth.MethodJSONAuth, Key: []byte("test-webauthn-session"),
		WebAuthnOrigin: "http://localhost:8000", MinimumPasswordLength: 8,
	}
	require.NoError(t, st.Settings.Save(set))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	server := &settings.Server{Root: t.TempDir()}
	handler, err := NewHandler(nil, nil, nil, st, server, fstest.MapFS{})
	require.NoError(t, err)
	return handler, st, set, server, db
}

func webauthnTestCall(handler http.Handler, path, origin, peer string, payload any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(payload)
	r := httptest.NewRequest(http.MethodPost, "http://localhost:8000/api/webauthn/login/"+path, bytes.NewReader(body))
	r.RemoteAddr = peer
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

type testAuthenticator struct {
	key        *ecdsa.PrivateKey
	credential []byte
	handle     []byte
	signCount  uint32
}

func newTestAuthenticator(t *testing.T, credentialID, handle []byte) *testAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &testAuthenticator{key: key, credential: credentialID, handle: handle}
}

func (a *testAuthenticator) storedCredential(t *testing.T) webauthn.Credential {
	t.Helper()
	encoded, err := a.key.PublicKey.Bytes()
	require.NoError(t, err)
	require.Len(t, encoded, 65)
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.EllipticKey),
			Algorithm: int64(webauthncose.AlgES256),
		},
		Curve:  int64(webauthncose.P256),
		XCoord: encoded[1:33],
		YCoord: encoded[33:65],
	})
	require.NoError(t, err)
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	return webauthn.Credential{
		ID:        a.credential,
		PublicKey: cose,
		Flags:     webauthn.NewCredentialFlags(flags),
	}
}

func (a *testAuthenticator) assertion(t *testing.T, challenge, origin string, handle []byte) json.RawMessage {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    origin,
	})
	require.NoError(t, err)
	rpIDHash := sha256.Sum256([]byte("localhost"))
	a.signCount++
	authData := make([]byte, 0, 37)
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, byte(protocol.FlagUserPresent|protocol.FlagUserVerified))
	authData = binary.BigEndian.AppendUint32(authData, a.signCount)
	clientDataHash := sha256.Sum256(clientData)
	signed := append(append([]byte{}, authData...), clientDataHash[:]...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(a.credential),
		"rawId": base64.RawURLEncoding.EncodeToString(a.credential),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(signature),
			"userHandle":        base64.RawURLEncoding.EncodeToString(handle),
		},
	})
	require.NoError(t, err)
	return raw
}

func newTestHandle(t *testing.T) []byte {
	t.Helper()
	handle, err := users.NewSecurityHandle()
	require.NoError(t, err)
	return handle
}

// legacySecurityHandle reproduces the deterministic handle of the
// intermediate release, which derived it from the account ID.
func legacySecurityHandle(id uint) []byte {
	handle := make([]byte, users.SecurityHandleSize)
	binary.BigEndian.PutUint64(handle, uint64(id))
	sum := sha256.Sum256(append([]byte("filebrowser:webauthn:handle:"), handle[:8]...))
	copy(handle[8:], sum[:users.SecurityHandleSize-8])
	return handle
}

func enrollTestAuthenticator(t *testing.T, st *storage.Storage, user *users.User, authenticator *testAuthenticator) {
	t.Helper()
	require.NoError(t, st.SecurityKeys.Change(user.ID, user.SessionVersion, func(_ *users.User, state *users.SecurityState) error {
		state.Handle = authenticator.handle
		state.Keys = []users.SecurityKey{{Label: "test", Credential: authenticator.storedCredential(t)}}
		return nil
	}))
}

func loginStartJSON(t *testing.T, response *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var ceremony struct {
		ID        string `json:"id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &ceremony))
	require.NotEmpty(t, ceremony.ID)
	require.NotEmpty(t, ceremony.PublicKey.Challenge)
	return ceremony.ID, ceremony.PublicKey.Challenge
}

func TestWebAuthnLoginStartHidesEnrollment(t *testing.T) {
	handler, st, set, _ := webauthnTestHandler(t)
	withKey, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	authenticator := newTestAuthenticator(t, []byte("resident-credential"), newTestHandle(t))
	enrollTestAuthenticator(t, st, withKey, authenticator)
	require.NoError(t, st.Users.Save(&users.User{Username: "password-only", Password: "pw"}))

	responses := map[string]*httptest.ResponseRecorder{}
	for name, payload := range map[string]any{
		"missing":       map[string]string{"username": "does-not-exist"},
		"password-only": map[string]string{"username": "password-only"},
		"enrolled":      map[string]string{"username": withKey.Username},
		"no-username":   map[string]string{},
	} {
		responses[name] = webauthnTestCall(handler, "start", set.WebAuthnOrigin, "192.0.2.20:123", payload)
	}

	normalize := func(response *httptest.ResponseRecorder) map[string]any {
		var body map[string]any
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
		body["id"] = "<id>"
		if publicKey, ok := body["publicKey"].(map[string]any); ok {
			publicKey["challenge"] = "<challenge>"
			require.NotContains(t, publicKey, "allowCredentials")
		} else {
			t.Fatalf("response has no publicKey object: %s", response.Body.String())
		}
		return body
	}
	reference := normalize(responses["missing"])
	require.Equal(t, http.StatusOK, responses["missing"].Code)
	require.Equal(t, "no-store", responses["missing"].Header().Get("Cache-Control"))
	require.Equal(t, "application/json; charset=utf-8", responses["missing"].Header().Get("Content-Type"))
	require.Empty(t, responses["missing"].Result().Cookies())
	for name, response := range responses {
		require.Equal(t, http.StatusOK, response.Code, name)
		require.Equal(t, reference, normalize(response), name)
	}
}

func TestWebAuthnUsernamelessLogin(t *testing.T) {
	handler, st, set, _ := webauthnTestHandler(t)
	account, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	authenticator := newTestAuthenticator(t, []byte("resident-credential"), newTestHandle(t))
	enrollTestAuthenticator(t, st, account, authenticator)

	start := webauthnTestCall(handler, "start", set.WebAuthnOrigin, "192.0.2.21:123", map[string]string{})
	id, challenge := loginStartJSON(t, start)
	assertion := authenticator.assertion(t, challenge, set.WebAuthnOrigin, authenticator.handle)
	finish := webauthnTestCall(handler, "finish", set.WebAuthnOrigin, "192.0.2.21:123", map[string]any{
		"id": id, "credential": assertion,
	})
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
	require.NotEmpty(t, finish.Body.String())
	require.Empty(t, finish.Result().Cookies())
}

func TestWebAuthnUsernamelessLoginRejectsWrongOrMissingUserHandle(t *testing.T) {
	handler, st, set, _ := webauthnTestHandler(t)
	alice, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	aliceAuth := newTestAuthenticator(t, []byte("alice-credential"), newTestHandle(t))
	enrollTestAuthenticator(t, st, alice, aliceAuth)
	bob := &users.User{Username: "bob", Password: "pw"}
	require.NoError(t, st.Users.Save(bob))
	bob, err = st.Users.Get("", false, bob.ID)
	require.NoError(t, err)
	bobAuth := newTestAuthenticator(t, []byte("bob-credential"), newTestHandle(t))
	enrollTestAuthenticator(t, st, bob, bobAuth)
	legacyHandle := legacySecurityHandle(alice.ID)
	require.NotEqual(t, aliceAuth.handle, bobAuth.handle, "each account needs its own handle")
	require.NotEqual(t, legacyHandle, aliceAuth.handle, "the handle must not encode the account ID")

	for name, handle := range map[string][]byte{
		"missing": nil,
		"unknown": newTestHandle(t),
		"other":   bobAuth.handle,
		"legacy":  legacyHandle,
	} {
		t.Run(name, func(t *testing.T) {
			start := webauthnTestCall(handler, "start", set.WebAuthnOrigin, "192.0.2.22:123", map[string]string{})
			id, challenge := loginStartJSON(t, start)
			assertion := aliceAuth.assertion(t, challenge, set.WebAuthnOrigin, handle)
			finish := webauthnTestCall(handler, "finish", set.WebAuthnOrigin, "192.0.2.22:123", map[string]any{
				"id": id, "credential": assertion,
			})
			require.Equal(t, http.StatusForbidden, finish.Code)
			require.Equal(t, "403 Forbidden\n", finish.Body.String())
		})
	}
}

func TestWebAuthnUsernamelessLoginRejectsStoredLegacyDerivedHandle(t *testing.T) {
	handler, st, set, _, db := webauthnTestHandlerWithDB(t)
	account, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	authenticator := newTestAuthenticator(t, []byte("legacy-resident-credential"), newTestHandle(t))
	enrollTestAuthenticator(t, st, account, authenticator)

	// Persist the state an intermediate release left behind: the deterministic
	// handle with enrolled keys. Change would heal it, so seed the bucket.
	state, err := st.SecurityKeys.Get(account.ID)
	require.NoError(t, err)
	legacy := legacySecurityHandle(account.ID)
	require.True(t, users.ValidSecurityHandle(legacy))
	require.True(t, users.IsLegacySecurityHandle(account.ID, legacy))
	state.Handle = legacy
	encoded, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, db.Bolt.Update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists([]byte("user_security"))
		if err != nil {
			return err
		}
		return bucket.Put(binary.BigEndian.AppendUint64(nil, uint64(account.ID)), encoded)
	}))
	stored, err := st.SecurityKeys.Get(account.ID)
	require.NoError(t, err)
	require.Equal(t, legacy, stored.Handle)
	require.Equal(t, state.Epoch, stored.Epoch)
	require.NotEmpty(t, stored.Keys)

	_, ok, err := st.SecurityKeys.FindByHandle(legacy)
	require.NoError(t, err)
	require.False(t, ok)

	login := func(t *testing.T, handle []byte) *httptest.ResponseRecorder {
		start := webauthnTestCall(handler, "start", set.WebAuthnOrigin, "192.0.2.24:123", map[string]string{})
		id, challenge := loginStartJSON(t, start)
		assertion := authenticator.assertion(t, challenge, set.WebAuthnOrigin, handle)
		return webauthnTestCall(handler, "finish", set.WebAuthnOrigin, "192.0.2.24:123", map[string]any{
			"id": id, "credential": assertion,
		})
	}
	finish := login(t, legacy)
	require.Equal(t, http.StatusForbidden, finish.Code, finish.Body.String())

	require.NoError(t, st.SecurityKeys.Change(account.ID, stored.Epoch, func(*users.User, *users.SecurityState) error {
		return nil
	}))
	healed, err := st.SecurityKeys.Get(account.ID)
	require.NoError(t, err)
	require.NotEqual(t, legacy, healed.Handle)
	require.True(t, users.ValidSecurityHandle(healed.Handle))
	require.False(t, users.IsLegacySecurityHandle(account.ID, healed.Handle))
	owner, ok, err := st.SecurityKeys.FindByHandle(healed.Handle)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, account.ID, owner)

	finish = login(t, healed.Handle)
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
}

func TestWebAuthnLoginFinishFailuresAreUniform(t *testing.T) {
	handler, st, set, _ := webauthnTestHandler(t)
	account, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	authenticator := newTestAuthenticator(t, []byte("resident-credential"), newTestHandle(t))
	enrollTestAuthenticator(t, st, account, authenticator)

	consume := func(t *testing.T) string {
		start := webauthnTestCall(handler, "start", set.WebAuthnOrigin, "192.0.2.23:123", map[string]string{})
		id, _ := loginStartJSON(t, start)
		return id
	}
	cases := []struct {
		name    string
		body    any
		prepare func(*testing.T) any
	}{
		{name: "malformed", body: map[string]any{"credential": "not-an-object"}},
		{name: "unknown id", body: map[string]any{"id": "unknown", "credential": map[string]any{}}},
		{name: "empty credential", prepare: func(t *testing.T) any {
			return map[string]any{"id": consume(t), "credential": map[string]any{}}
		}},
		{name: "wrong type", prepare: func(t *testing.T) any {
			return map[string]any{"id": consume(t), "credential": map[string]any{"type": "unexpected"}}
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			body := test.body
			if test.prepare != nil {
				body = test.prepare(t)
			}
			response := webauthnTestCall(handler, "finish", set.WebAuthnOrigin, "192.0.2.23:123", body)
			require.Equal(t, http.StatusForbidden, response.Code)
			require.Equal(t, "403 Forbidden\n", response.Body.String())
			require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
			require.Empty(t, response.Result().Cookies())
		})
	}
}

func TestWebAuthnRegistrationRequestsResidentKey(t *testing.T) {
	st := sessionTestStorage(t, []byte("test-webauthn-session"))
	set := &settings.Settings{
		AuthMethod: auth.MethodJSONAuth, Key: []byte("test-webauthn-session"),
		WebAuthnOrigin: "http://localhost:8000", MinimumPasswordLength: 8,
	}
	require.NoError(t, st.Settings.Save(set))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	account, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	account.Password, err = users.HashPwd("current-password")
	require.NoError(t, err)
	require.NoError(t, st.Users.Update(account))
	wa, err := auth.NewWebAuthn(set.WebAuthnOrigin)
	require.NoError(t, err)
	a := &securityKeyAuth{wa: wa, origin: set.WebAuthnOrigin, cache: newKeyChallengeCache()}
	d := &data{store: st, settings: set, user: account, server: &settings.Server{Root: t.TempDir()}}
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{"label":"primary","currentPassword":"current-password"}`)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	status, err := a.registerStart(w, r, d)
	require.NoError(t, err)
	require.Zero(t, status)
	var ceremony struct {
		PublicKey struct {
			AuthenticatorSelection struct {
				ResidentKey        string `json:"residentKey"`
				RequireResidentKey bool   `json:"requireResidentKey"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ceremony))
	require.Equal(t, "required", ceremony.PublicKey.AuthenticatorSelection.ResidentKey)
	require.True(t, ceremony.PublicKey.AuthenticatorSelection.RequireResidentKey)
}
