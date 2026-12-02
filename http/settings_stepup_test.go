package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestSettingsProvisioningRequiresKeyProof(t *testing.T) {
	st := sessionTestStorage(t, []byte("settings-test-key"))
	set, err := st.Settings.Get()
	require.NoError(t, err)
	set.AuthMethod = auth.MethodJSONAuth
	set.WebAuthnOrigin = "http://localhost:8000"
	require.NoError(t, st.Settings.Save(set))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	admin, err := st.Users.Get("", false, uint(1))
	require.NoError(t, err)
	admin.Perm.Admin = true
	admin.Password, err = users.HashPwd("admin-fallback-password")
	require.NoError(t, err)
	require.NoError(t, st.Users.Update(admin))
	enrollTestKey(t, st, admin)
	require.NoError(t, st.SecurityKeys.Change(admin.ID, admin.SessionVersion+1, func(_ *users.User, state *users.SecurityState) error {
		state.AllowPasswordLogin = true
		return nil
	}))

	handler, err := NewHandler(nil, nil, nil, st, &settings.Server{Root: t.TempDir()}, fstest.MapFS{})
	require.NoError(t, err)
	call := func(method, path, body, token string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Auth", token)
		r.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(w, r)
		return w
	}
	login := call(http.MethodPost, "/api/login", `{"username":"session-user","password":"admin-fallback-password"}`, "")
	require.Equal(t, http.StatusOK, login.Code)
	token := login.Body.String()
	require.Equal(t, http.StatusOK, call(http.MethodGet, "/api/settings", "", token).Code)
	update := `{"signup":true,"createUserDir":true,"defaults":{"scope":"/","perm":{"modify":true}}}`
	require.Equal(t, http.StatusForbidden, call(http.MethodPut, "/api/settings", update, token).Code)
	require.Equal(t, http.StatusMethodNotAllowed,
		call(http.MethodPost, "/api/signup", `{"username":"new-user","password":"new-user-password"}`, "").Code)
	after, err := st.Settings.Get()
	require.NoError(t, err)
	require.Equal(t, set, after)
}
