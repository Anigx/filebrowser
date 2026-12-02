package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/asdine/storm/v3"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	fbAuth "github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/diskcache"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/sessions"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestSignupScopeContainment(t *testing.T) {
	const username = "new-user"
	const credentials = `{"username":"new-user","password":"FixturePassword123!"}`
	for _, tt := range []struct {
		name          string
		createUserDir bool
	}{
		{name: "with home provisioning", createUserDir: true},
		{name: "without home provisioning"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			st, err := bolt.NewStorage(db)
			require.NoError(t, err)
			st.Audit = nil

			filePerms := users.Permissions{Create: true, Modify: true, Delete: true, Rename: true, Share: true, Download: true}
			defaultPerms := filePerms
			defaultPerms.Admin, defaultPerms.Execute = true, true
			require.NoError(t, st.Settings.Save(&settings.Settings{
				Key:                   []byte("test-signing-key"),
				AuthMethod:            fbAuth.MethodJSONAuth,
				Signup:                true,
				CreateUserDir:         tt.createUserDir,
				UserHomeBasePath:      "/",
				MinimumPasswordLength: 1,
				FileMode:              0o644,
				DirMode:               0o755,
				Defaults: settings.UserDefaults{
					Scope: "/", Perm: defaultPerms, Commands: []string{"fixture-command"},
				},
			}))
			require.NoError(t, st.Auth.Save(&fbAuth.JSONAuth{}))
			handler, err := NewHandler(nil, diskcache.NewNoOp(), newMemoryUploadCache(), st, &settings.Server{Root: root}, fstest.MapFS{})
			require.NoError(t, err)
			call := func(method, path, body, token string) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(method, path, strings.NewReader(body))
				req.Header.Set("X-Auth", token)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec
			}

			signup := call(http.MethodPost, "/api/signup", credentials, "")
			user, err := st.Users.Get(root, false, username)
			if !tt.createUserDir {
				if user != nil {
					t.Fatalf("signup without home provisioning created an account with scope %q (status %d)", user.Scope, signup.Code)
				}
				require.ErrorIs(t, err, fberrors.ErrNotExist)
				require.Equal(t, http.StatusMethodNotAllowed, signup.Code)
				require.NoDirExists(t, filepath.Join(root, username))
				return
			}

			require.Equal(t, http.StatusOK, signup.Code, signup.Body.String())
			require.NoError(t, err)
			require.Equal(t, "/"+username, user.Scope)
			require.Equal(t, filePerms, user.Perm)
			require.Empty(t, user.Commands)
			require.DirExists(t, filepath.Join(root, username))

			login := call(http.MethodPost, "/api/login", credentials, "")
			require.Equal(t, http.StatusOK, login.Code, login.Body.String())
			token := login.Body.String()

			outside := filepath.Join(root, "outside.txt")
			require.NoError(t, os.WriteFile(outside, []byte("outside fixture"), 0o644))
			require.Equal(t, http.StatusNotFound, call(http.MethodGet, "/api/raw/outside.txt", "", token).Code)
			require.Equal(t, http.StatusNotFound, call(http.MethodPut, "/api/resources/outside.txt", "changed", token).Code)
			require.Equal(t, http.StatusNotFound, call(http.MethodDelete, "/api/resources/outside.txt", "", token).Code)
			content, err := os.ReadFile(outside)
			require.NoError(t, err)
			require.Equal(t, "outside fixture", string(content))

			require.Equal(t, http.StatusOK, call(http.MethodPost, "/api/resources/own.txt", "uploaded", token).Code)
			require.Equal(t, http.StatusOK, call(http.MethodPut, "/api/resources/own.txt", "updated", token).Code)
			own := call(http.MethodGet, "/api/raw/own.txt", "", token)
			require.Equal(t, http.StatusOK, own.Code, own.Body.String())
			require.Equal(t, "updated", own.Body.String())
			ownFile := filepath.Join(root, username, "own.txt")
			require.FileExists(t, ownFile)
			require.NoFileExists(t, filepath.Join(root, "own.txt"))
			require.Equal(t, http.StatusNoContent, call(http.MethodDelete, "/api/resources/own.txt", "", token).Code)
			require.NoFileExists(t, ownFile)
		})
	}
}

// Regression for the username-normalization home-directory collision
// (GHSA-7rc3-g7h6-22m7): with Signup and CreateUserDir enabled, two distinct
// usernames that cleanUsername() normalizes to the same directory must not be
// handed the same home directory. The second registration is rejected.
func TestSignupRejectsCollidingNormalizedScope(t *testing.T) {
	root := t.TempDir()

	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatalf("failed to get storage: %v", err)
	}
	if err := st.Settings.Save(&settings.Settings{
		Key:                   []byte("test-signing-key"),
		Signup:                true,
		CreateUserDir:         true,
		UserHomeBasePath:      "/users",
		MinimumPasswordLength: 1,
	}); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}

	server := &settings.Server{Root: root}

	signup := func(username string) *httptest.ResponseRecorder {
		body := `{"username":"` + username + `","password":"CollidePw12345!"}`
		req, _ := http.NewRequest(http.MethodPost, "/signup", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handle(signupHandler, "", st, server).ServeHTTP(rec, req)
		return rec
	}

	// Victim registers first and gets /users/teamone-x.
	if rec := signup("teamone-x"); rec.Code != http.StatusOK {
		t.Fatalf("first signup: expected 200, got %d body=%q", rec.Code, rec.Body.String())
	}

	// Attacker picks a distinct username that normalizes to the same scope.
	if rec := signup("teamone/x"); rec.Code != http.StatusConflict {
		t.Fatalf("VULNERABLE: colliding signup expected 409, got %d body=%q", rec.Code, rec.Body.String())
	}

	// The shared scope must still be owned solely by the first user.
	owner, err := st.Users.GetByScope("/users/teamone-x")
	if err != nil {
		t.Fatalf("expected first user to own the scope: %v", err)
	}
	if owner.Username != "teamone-x" {
		t.Fatalf("scope owner = %q, want teamone-x", owner.Username)
	}
}

// Expiry is a hard boundary even with a matching trusted proxy identity and
// a non-default logout page. A fresh proxy login, not an expired JWT renewal,
// is the reauthentication contract.
func TestProxySessionExpiryAndReauthentication(t *testing.T) {
	const proxyHeader = "X-Fb-User"
	key := []byte("test-signing-key")
	perm := users.Permissions{Download: true}
	st := scopedUserStorage(t, t.TempDir(), perm, key)
	if err := st.Settings.Save(&settings.Settings{
		Key: key, AuthMethod: fbAuth.MethodProxyAuth, LogoutPage: "/logged-out",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Auth.Save(&fbAuth.ProxyAuth{Header: proxyHeader}); err != nil {
		t.Fatal(err)
	}
	server := &settings.Server{TrustedProxyIPs: []string{"192.0.2.1"}}
	protected := withUser(func(_ http.ResponseWriter, _ *http.Request, _ *data) (int, error) {
		return http.StatusOK, nil
	})
	request := func(handler handleFunc, token, identity, peer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Auth", token)
		r.Header.Set(proxyHeader, identity)
		w := httptest.NewRecorder()
		handle(handler, "", st, server).ServeHTTP(w, r)
		return w
	}
	tokenFor := func(jwtExpiry, sessionExpiry time.Time, signingKey []byte, revoked bool) string {
		id, err := newSessionID()
		if err != nil {
			t.Fatal(err)
		}
		claims := &authToken{User: userInfo{ID: 1, Username: "u", Perm: perm}, RegisteredClaims: jwt.RegisteredClaims{
			ID: id, ExpiresAt: jwt.NewNumericDate(jwtExpiry),
		}}
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(signingKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Sessions.Create(sessions.Session{ID: id, UserID: 1, ExpiresAt: sessionExpiry}); err != nil {
			t.Fatal(err)
		}
		if revoked {
			if err := st.Sessions.Revoke(id); err != nil {
				t.Fatal(err)
			}
		}
		return token
	}
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	expired := tokenFor(past, past, key, false)
	for name, token := range map[string]string{
		"expired JWT and session": expired,
		// An inconsistent store must never extend the signed JWT's lifetime.
		"expired JWT with longer persisted session": tokenFor(past, future, key, false),
		"valid JWT with expired session":            tokenFor(future, past, key, false),
		"revoked session":                           tokenFor(future, future, key, true),
		"expired and invalid signature":             tokenFor(past, future, []byte("wrong-key"), false),
	} {
		t.Run(name, func(t *testing.T) {
			for _, identity := range []string{"", "someone-else", "u"} {
				for _, peer := range []string{"192.0.2.1:1234", "198.51.100.1:1234"} {
					for _, handler := range []handleFunc{protected, renewHandler(time.Hour), logoutHandler} {
						rec := request(handler, token, identity, peer)
						if rec.Code != http.StatusUnauthorized {
							t.Fatalf("identity=%q peer=%q status=%d, want 401", identity, peer, rec.Code)
						}
						if hint := rec.Header().Get("X-Renew-Token"); hint != "" {
							t.Fatalf("rejected token received renewal hint %q", hint)
						}
					}
				}
			}
		})
	}
	// Existing unexpired bearer sessions remain compatible without proxy headers.
	if rec := request(protected, signToken(t, st, perm, key), "", "198.51.100.1:1234"); rec.Code != http.StatusOK {
		t.Fatalf("valid bearer token status=%d", rec.Code)
	}
	for _, tc := range []struct{ identity, peer string }{
		{"u", "198.51.100.1:1234"}, {"", "192.0.2.1:1234"},
	} {
		if rec := request(loginHandler(time.Hour), expired, tc.identity, tc.peer); rec.Code != http.StatusForbidden {
			t.Fatalf("unauthenticated proxy login status=%d, want 403", rec.Code)
		}
	}
	rec := request(loginHandler(time.Hour), expired, "u", "192.0.2.1:1234")
	if rec.Code != http.StatusOK {
		t.Fatalf("fresh trusted proxy login status=%d body=%q", rec.Code, rec.Body.String())
	}
	fresh := rec.Body.String()
	if fresh == expired {
		t.Fatal("proxy login reused expired token")
	}
	if rec := request(protected, fresh, "", "198.51.100.1:1234"); rec.Code != http.StatusOK {
		t.Fatalf("fresh token status=%d", rec.Code)
	}
	if rec := request(logoutHandler, fresh, "u", "192.0.2.1:1234"); rec.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d", rec.Code)
	}
	for _, handler := range []handleFunc{protected, renewHandler(time.Hour), logoutHandler} {
		if rec := request(handler, fresh, "u", "192.0.2.1:1234"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("logged-out token status=%d", rec.Code)
		}
	}

	// Deletion invalidates access and renewal even if its JTI row remains.
	deletedUserToken := signToken(t, st, perm, key)
	if err := st.Users.Delete(uint(1)); err != nil {
		t.Fatal(err)
	}
	for _, handler := range []handleFunc{protected, renewHandler(time.Hour), logoutHandler} {
		rec := request(handler, deletedUserToken, "u", "192.0.2.1:1234")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("deleted-user token status=%d, want 401", rec.Code)
		}
		if rec.Header().Get("X-Renew-Token") != "" {
			t.Fatal("deleted user received renewal hint")
		}
	}
}

func TestKeyEnrollmentRevokesSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := storm.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st, err := bolt.NewStorage(db)
	require.NoError(t, err)
	server := &settings.Server{Root: t.TempDir()}
	set := &settings.Settings{AuthMethod: fbAuth.MethodJSONAuth, Key: []byte("test-signing-key")}
	require.NoError(t, st.Settings.Save(set))
	require.NoError(t, st.Auth.Save(&fbAuth.JSONAuth{}))
	hash, err := users.HashPwd("first-password")
	require.NoError(t, err)
	u := &users.User{Username: "alice", Password: hash}
	require.NoError(t, st.Users.Save(u))

	call := func(handler handleFunc, method, token, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/", strings.NewReader(body))
		if token != "" {
			req.Header.Set("X-Auth", token)
		}
		handle(handler, "", st, server).ServeHTTP(rec, req)
		return rec
	}
	login := func() *httptest.ResponseRecorder {
		return call(loginHandler(time.Hour), http.MethodPost, "", `{"username":"alice","password":"first-password"}`)
	}
	before := login()
	require.Equal(t, http.StatusOK, before.Code)
	token := before.Body.String()
	protected := withUser(func(http.ResponseWriter, *http.Request, *data) (int, error) {
		return http.StatusOK, nil
	})
	require.Equal(t, http.StatusOK, call(protected, http.MethodGet, token, "").Code)

	require.NoError(t, st.SecurityKeys.Change(u.ID, 0, func(_ *users.User, sec *users.SecurityState) error {
		sec.Handle = []byte("01234567890123456789012345678901")
		sec.Keys = []users.SecurityKey{{
			Label: "test key", CreatedAt: time.Now(),
			Credential: webauthn.Credential{ID: []byte("test-credential"), PublicKey: []byte("test-public-key")},
		}}
		return nil
	}))
	checkKeyRequirementAndRevocation := func() {
		require.Equal(t, http.StatusForbidden, login().Code)
		require.Equal(t, http.StatusForbidden, call(loginHandler(time.Hour), http.MethodPost, "", `{"username":"alice","password":"wrong"}`).Code)
		require.Equal(t, http.StatusUnauthorized, call(protected, http.MethodGet, token, "").Code)
		require.Equal(t, http.StatusUnauthorized, call(renewHandler(time.Hour), http.MethodPost, token, "").Code)
	}
	checkKeyRequirementAndRevocation()
	require.NoError(t, db.Close())
	db, err = storm.Open(path)
	require.NoError(t, err)
	st, err = bolt.NewStorage(db)
	require.NoError(t, err)
	checkKeyRequirementAndRevocation()
}
