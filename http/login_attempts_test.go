package fbhttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestPasswordLoginBudget(t *testing.T) {
	for _, config := range []struct {
		name   string
		origin string
	}{
		{name: "without WebAuthn or CAPTCHA"},
		{name: "with WebAuthn", origin: "https://files.example"},
	} {
		t.Run(config.name, func(t *testing.T) {
			t.Run("peer budget across accounts", func(t *testing.T) {
				login := passwordLoginFixture(t, config.origin)
				for i := range 10 {
					// Source ports and forwarded IPs are not part of the peer key.
					require.Equal(t, http.StatusForbidden, login(fmt.Sprintf("192.0.2.1:%d", 1000+i),
						fmt.Sprintf("192.0.2.%d", 10+i), fmt.Sprintf("missing-%d", i), "wrong").Code, "attempt %d", i+1)
				}
				requirePasswordLoginLimited(t, login("192.0.2.1:2000", "192.0.2.200", "alice", "wrong"))
				require.Equal(t, http.StatusForbidden, login("192.0.2.2:2000", "", "alice", "wrong").Code)
			})

			t.Run("normalized account budget across peers", func(t *testing.T) {
				login := passwordLoginFixture(t, config.origin)
				for i := range 20 {
					peer := fmt.Sprintf("198.51.100.%d:123", i+1)
					require.Equal(t, http.StatusForbidden, login(peer, "", "alice", "wrong").Code)
					require.Equal(t, http.StatusForbidden, login(peer, "", "missing", "wrong").Code)
				}
				known := login("198.51.100.100:123", "", " ALICE ", "wrong")
				unknown := login("198.51.100.100:123", "", " MISSING ", "wrong")
				requirePasswordLoginLimited(t, known)
				requirePasswordLoginLimited(t, unknown)
				require.Equal(t, known.Body.String(), unknown.Body.String())
				require.Equal(t, http.StatusForbidden, login("198.51.100.100:123", "", "someone-else", "wrong").Code)
			})

			t.Run("successful login resets only the account", func(t *testing.T) {
				login := passwordLoginFixture(t, config.origin)
				for i := range 19 {
					peer := fmt.Sprintf("203.0.113.%d:123", 1+i/10)
					require.Equal(t, http.StatusForbidden, login(peer, "", "alice", "wrong").Code)
				}
				require.Equal(t, http.StatusOK, login("203.0.113.2:123", "", "alice", "fixture-password").Code)
				requirePasswordLoginLimited(t, login("203.0.113.2:456", "", "missing", "wrong"))
				for i := range 20 {
					peer := fmt.Sprintf("203.0.113.%d:123", 3+i/10)
					require.Equal(t, http.StatusForbidden, login(peer, "", "alice", "wrong").Code, "attempt %d after login", i+1)
				}
				requirePasswordLoginLimited(t, login("203.0.113.5:123", "", "alice", "wrong"))
			})
		})
	}
}

func passwordLoginFixture(t *testing.T, origin string) func(peer, forwardedFor, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	key := []byte("password-login-budget-test")
	st := sessionTestStorage(t, key)
	st.Audit = nil
	require.NoError(t, st.Settings.Save(&settings.Settings{Key: key, AuthMethod: auth.MethodJSONAuth, WebAuthnOrigin: origin}))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, st.Users.Save(&users.User{Username: "alice", Password: string(hash)}))
	handler, err := NewHandler(nil, nil, nil, st, &settings.Server{Root: t.TempDir()}, fstest.MapFS{})
	require.NoError(t, err)
	return func(peer, forwardedFor, username, password string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
		r := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", forwardedFor)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
}

func requirePasswordLoginLimited(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusTooManyRequests, response.Code)
	seconds, err := strconv.Atoi(response.Header().Get("Retry-After"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, seconds, 1)
	require.LessOrEqual(t, seconds, 60)
}

func TestPasswordLoginBudgetNameTableCapacity(t *testing.T) {
	budget := passwordLoginBudget{attempts: newLoginAttempts()}
	now := time.Now()
	for i := range attemptTableSize {
		peer := fmt.Sprintf("peer-%d", i/loginPeerAttempts)
		require.Zero(t, budget.take(peer, fmt.Sprintf("name-%d", i), now))
	}
	require.Equal(t, 30*time.Second, budget.take("next-peer", "untracked", now.Add(30*time.Second)))
	require.Zero(t, budget.take("next-peer", "name-0", now.Add(30*time.Second)))
	require.Zero(t, budget.take("next-peer", "untracked", now.Add(time.Minute)))
}
