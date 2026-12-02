package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// MethodJSONAuth is used to identify json auth.
const MethodJSONAuth settings.AuthMethod = "json"

var ErrLoginRateLimited = errors.New("too many login attempts")

// dummyHash is used to prevent user enumeration timing attacks.
// It MUST be a valid bcrypt hash.
const dummyHash = "$2a$10$O4mEMeOL/nit6zqe.WQXauLRbRlzb3IgLHsa26Pf0N/GiU9b.wK1m"

type jsonCred struct {
	Password  string `json:"password"`
	Username  string `json:"username"`
	ReCaptcha string `json:"recaptcha"`
}

// JSONAuth is a json implementation of an Auther.
type JSONAuth struct {
	ReCaptcha *ReCaptcha `json:"recaptcha" yaml:"recaptcha"`
}

// Auth authenticates the user via a json in content body.
func (a JSONAuth) Auth(r *http.Request, usr users.Store, _ *settings.Settings, srv *settings.Server) (*users.User, error) {
	return a.AuthWithRateLimit(r, usr, srv, nil)
}

// AuthWithRateLimit checks the same decoded username used for authentication
// before contacting reCAPTCHA or comparing a password.
func (a JSONAuth) AuthWithRateLimit(r *http.Request, usr users.Store, srv *settings.Server, allow func(string) bool) (*users.User, error) {
	var cred jsonCred
	valid := r.Body != nil && json.NewDecoder(r.Body).Decode(&cred) == nil
	if !valid {
		cred.Username = ""
	}
	if allow != nil && !allow(cred.Username) {
		return nil, ErrLoginRateLimited
	}
	if !valid {
		return nil, os.ErrPermission
	}

	// If ReCaptcha is enabled, check the code.
	ok, err := a.CheckReCaptcha(cred.ReCaptcha)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, os.ErrPermission
	}

	u, err := usr.Get(srv.Root, srv.FollowExternalSymlinks, cred.Username)

	// Do the same bcrypt work for missing accounts and blocked password logins.
	passwordAllowed := err == nil && !u.KeyOnly && !u.RequireSecurityKey
	hash := dummyHash
	if passwordAllowed {
		hash = u.Password
	}

	if !users.CheckPwd(cred.Password, hash) {
		return nil, os.ErrPermission
	}

	if !passwordAllowed {
		return nil, os.ErrPermission
	}

	return u, nil
}

func (a JSONAuth) CheckReCaptcha(response string) (bool, error) {
	if a.ReCaptcha == nil || a.ReCaptcha.Secret == "" {
		return true, nil
	}
	if response == "" {
		return false, nil
	}
	return a.ReCaptcha.Ok(response)
}

// LoginPage tells that json auth doesn't require a login page.
func (a JSONAuth) LoginPage() bool {
	return true
}

const reCaptchaAPI = "/recaptcha/api/siteverify"

// ReCaptcha identifies a recaptcha connection.
type ReCaptcha struct {
	Host   string `json:"host"`
	Key    string `json:"key"`
	Secret string `json:"secret"`
}

// Ok checks if a reCaptcha responde is correct.
func (r *ReCaptcha) Ok(response string) (bool, error) {
	body := url.Values{}
	body.Set("secret", r.Secret)
	body.Add("response", response)

	client := &http.Client{}

	resp, err := client.Post(
		r.Host+reCaptchaAPI,
		"application/x-www-form-urlencoded",
		strings.NewReader(body.Encode()),
	)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, nil
	}

	var data struct {
		Success bool `json:"success"`
	}

	err = json.NewDecoder(resp.Body).Decode(&data)
	if err != nil {
		return false, err
	}

	return data.Success, nil
}
