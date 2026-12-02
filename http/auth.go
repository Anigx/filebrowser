package fbhttp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/golang-jwt/jwt/v5/request"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/execgate"
	"github.com/filebrowser/filebrowser/v2/sessions"
	"github.com/filebrowser/filebrowser/v2/users"
)

const (
	DefaultTokenExpirationTime = time.Hour * 2

	maxAuthBodySize = 1 << 20 // 1 MiB
)

type userInfo struct {
	ID                    uint              `json:"id"`
	Locale                string            `json:"locale"`
	ViewMode              users.ViewMode    `json:"viewMode"`
	SingleClick           bool              `json:"singleClick"`
	RedirectAfterCopyMove bool              `json:"redirectAfterCopyMove"`
	Perm                  users.Permissions `json:"perm"`
	Commands              []string          `json:"commands"`
	LockPassword          bool              `json:"lockPassword"`
	HideDotfiles          bool              `json:"hideDotfiles"`
	DateFormat            bool              `json:"dateFormat"`
	Username              string            `json:"username"`
	AceEditorTheme        string            `json:"aceEditorTheme"`
	SessionVersion        uint64            `json:"sessionVersion"`
	KeyOnly               bool              `json:"keyOnly,omitempty"`
	HasSecurityKeys       bool              `json:"hasSecurityKeys,omitempty"`
}

type authToken struct {
	User userInfo `json:"user"`
	jwt.RegisteredClaims
}

type extractor []string

func (e extractor) ExtractToken(r *http.Request) (string, error) {
	token, _ := request.HeaderExtractor{"X-Auth"}.ExtractToken(r)

	// Checks if the token isn't empty and if it contains two dots.
	// The former prevents incompatibility with URLs that previously
	// used basic auth.
	if token != "" && strings.Count(token, ".") == 2 {
		return token, nil
	}

	if r.Method == http.MethodGet {
		cookie, _ := r.Cookie("auth")
		if cookie != nil && strings.Count(cookie.Value, ".") == 2 {
			return cookie.Value, nil
		}
	}

	return "", request.ErrNoTokenInRequest
}

func withUser(fn handleFunc) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		keyFunc := func(_ *jwt.Token) (interface{}, error) {
			return d.settings.Key, nil
		}

		var tk authToken
		p := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
		token, err := request.ParseFromRequest(r, &extractor{}, keyFunc, request.WithClaims(&tk), request.WithParser(p))
		// Expired JWTs are never renewable, including under proxy auth. Clients
		// must obtain a new session through /login, which checks the trusted peer
		// and current proxy identity independently of the rejected token.
		if err != nil || token == nil || !token.Valid {
			return http.StatusUnauthorized, nil
		}

		if tk.ID == "" || tk.ExpiresAt == nil || d.store.Sessions == nil {
			return http.StatusUnauthorized, nil
		}
		valid, err := d.store.Sessions.Valid(tk.ID, tk.User.ID)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if !valid {
			return http.StatusUnauthorized, nil
		}

		d.user, err = d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, tk.User.ID)
		if errors.Is(err, fberrors.ErrNotExist) {
			return http.StatusUnauthorized, nil
		}
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if tk.User.SessionVersion != d.user.SessionVersion {
			return http.StatusUnauthorized, nil
		}
		if !d.authNoRenew && time.Until(tk.ExpiresAt.Time) < time.Hour {
			w.Header().Add("X-Renew-Token", "true")
		}
		d.sessionID = tk.ID

		canonicalizeRequestPath(r)
		return fn(w, r, d)
	}
}

func withAdmin(fn handleFunc) handleFunc {
	return withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		if !d.user.Perm.Admin {
			return http.StatusForbidden, nil
		}

		return fn(w, r, d)
	})
}

func loginHandler(tokenExpireTime time.Duration) handleFunc {
	budget := passwordLoginBudget{attempts: newLoginAttempts()}
	return func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodySize)
		}

		auther, err := d.store.Auth.Get(d.settings.AuthMethod)
		if err != nil {
			return http.StatusInternalServerError, err
		}

		var user *users.User
		var retryAfter time.Duration
		jsonAuth, passwordLogin := auther.(*auth.JSONAuth)
		if passwordLogin {
			w.Header().Set("Cache-Control", "no-store")
			user, err = jsonAuth.AuthWithRateLimit(r, d.store.Users, d.server, func(username string) bool {
				retryAfter = budget.take(r.RemoteAddr, username, time.Now())
				return retryAfter == 0
			})
		} else {
			user, err = auther.Auth(r, d.store.Users, d.settings, d.server)
		}
		switch {
		case errors.Is(err, auth.ErrLoginRateLimited):
			seconds := (retryAfter + time.Second - 1) / time.Second
			w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
			d.recordEntry(r, audit.Entry{Action: audit.ActionLogin}, nil)
			return http.StatusTooManyRequests, nil
		case errors.Is(err, os.ErrPermission):
			d.recordEntry(r, audit.Entry{Action: audit.ActionLogin}, nil)
			return http.StatusForbidden, nil
		case errors.Is(err, execgate.ErrUnavailable):
			d.recordEntry(r, audit.Entry{Action: audit.ActionLogin}, nil)
			return http.StatusForbidden, err
		case err != nil:
			d.recordEntry(r, audit.Entry{Action: audit.ActionLogin}, nil)
			return http.StatusInternalServerError, err
		}

		status, err := printToken(w, d, user, tokenExpireTime, "")
		success := status == 0 && err == nil
		if success && passwordLogin {
			budget.resetAccount(user.Username)
		}
		d.recordEntry(r, audit.Entry{Action: audit.ActionLogin, Success: success}, user)
		return status, err
	}
}

type signupBody struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

var signupHandler = func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if !d.settings.Signup || !d.settings.CreateUserDir {
		return http.StatusMethodNotAllowed, nil
	}

	if r.Body == nil {
		return http.StatusBadRequest, nil
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodySize)

	info := &signupBody{}
	err := json.NewDecoder(r.Body).Decode(info)
	if err != nil {
		return http.StatusBadRequest, err
	}

	if info.Password == "" || info.Username == "" {
		return http.StatusBadRequest, nil
	}

	user := &users.User{
		Username: info.Username,
	}

	d.settings.Defaults.Apply(user)

	// Users signed up via the signup handler should never become admins, even
	// if that is the default permission.
	user.Perm.Admin = false

	// Self-registered users should not inherit execution capabilities from
	// default settings, regardless of what the administrator has configured
	// as the default. Execution rights must be explicitly granted by an admin.
	user.Perm.Execute = false
	user.Commands = []string{}

	pwd, err := users.ValidateAndHashPwd(info.Password, d.settings.MinimumPasswordLength)
	if err != nil {
		return http.StatusBadRequest, err
	}

	user.Password = pwd

	// Ignore Defaults.Scope: signup always derives a home from the username.
	derivedScope, err := d.settings.CreateUserHome(user, d.server.Root, false)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	log.Printf("new user: %s, home dir: [%s].", user.Username, user.Scope)

	err = d.store.Users.SaveProvisioned(user, derivedScope)
	if errors.Is(err, fberrors.ErrExist) {
		return http.StatusConflict, err
	} else if err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func renewHandler(tokenExpireTime time.Duration) handleFunc {
	return withUser(func(w http.ResponseWriter, _ *http.Request, d *data) (int, error) {
		w.Header().Set("X-Renew-Token", "false")
		return printToken(w, d, d.user, tokenExpireTime, d.sessionID)
	})
}

// logoutHandler revokes only the JWT presented on this request.
var logoutHandler = withUser(func(_ http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if err := d.store.Sessions.Revoke(d.sessionID); err != nil {
		d.recordEntry(r, audit.Entry{Action: audit.ActionLogout}, d.user)
		return http.StatusInternalServerError, err
	}
	d.recordEntry(r, audit.Entry{Action: audit.ActionLogout, Success: true}, d.user)
	return http.StatusNoContent, nil
})

func printToken(w http.ResponseWriter, d *data, user *users.User, tokenExpirationTime time.Duration, previousID string) (int, error) {
	jti, err := newSessionID()
	if err != nil {
		return http.StatusInternalServerError, err
	}
	expiresAt := time.Now().Add(tokenExpirationTime)
	claims := &authToken{
		User: userInfo{
			ID:                    user.ID,
			Locale:                user.Locale,
			ViewMode:              user.ViewMode,
			SingleClick:           user.SingleClick,
			RedirectAfterCopyMove: user.RedirectAfterCopyMove,
			Perm:                  user.Perm,
			LockPassword:          user.LockPassword,
			Commands:              user.Commands,
			HideDotfiles:          user.HideDotfiles,
			DateFormat:            user.DateFormat,
			Username:              user.Username,
			AceEditorTheme:        user.AceEditorTheme,
			SessionVersion:        user.SessionVersion,
			KeyOnly:               user.KeyOnly,
			HasSecurityKeys:       user.HasSecurityKeys,
		},
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			Issuer:    "File Browser",
			ID:        jti,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(d.settings.Key)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	next := sessions.Session{ID: jti, UserID: user.ID, ExpiresAt: expiresAt}
	if previousID == "" {
		err = d.store.Sessions.Create(next)
	} else {
		var rotated bool
		rotated, err = d.store.Sessions.Rotate(previousID, next)
		if err == nil && !rotated {
			return http.StatusUnauthorized, nil
		}
	}
	if err != nil {
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Content-Type", "text/plain")
	if _, err := w.Write([]byte(signed)); err != nil {
		return http.StatusInternalServerError, err
	}
	return 0, nil
}

func newSessionID() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
