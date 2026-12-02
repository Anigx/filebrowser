package fbhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/execgate"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
)

type settingsData struct {
	Signup                bool                  `json:"signup"`
	HideLoginButton       bool                  `json:"hideLoginButton"`
	CreateUserDir         bool                  `json:"createUserDir"`
	MinimumPasswordLength uint                  `json:"minimumPasswordLength"`
	UserHomeBasePath      string                `json:"userHomeBasePath"`
	Defaults              settings.UserDefaults `json:"defaults"`
	AuthMethod            settings.AuthMethod   `json:"authMethod"`
	Rules                 []rules.Rule          `json:"rules"`
	Branding              settings.Branding     `json:"branding"`
	Tus                   settings.Tus          `json:"tus"`
	Shell                 []string              `json:"shell"`
	Commands              map[string][]string   `json:"commands"`
}

var settingsGetHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	data := &settingsData{
		Signup:                d.settings.Signup,
		HideLoginButton:       d.settings.HideLoginButton,
		CreateUserDir:         d.settings.CreateUserDir,
		MinimumPasswordLength: d.settings.MinimumPasswordLength,
		UserHomeBasePath:      d.settings.UserHomeBasePath,
		Defaults:              d.settings.Defaults,
		AuthMethod:            d.settings.AuthMethod,
		Rules:                 d.settings.Rules,
		Branding:              d.settings.Branding,
		Tus:                   d.settings.Tus,
		Shell:                 d.settings.Shell,
		Commands:              d.settings.Commands,
	}

	return renderJSON(w, r, data)
})

var settingsPutHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	var req struct {
		settingsData
		Proof string `json:"proof"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBodySize)).Decode(&req)
	if err != nil {
		return http.StatusBadRequest, nil
	}
	if d.user.HasSecurityKeys && !d.keyAuth.fresh(d, keyAction{Action: "update-settings"}, 0, "", req.Proof) {
		return http.StatusForbidden, nil
	}
	if !execgate.Available && addsHooks(d.settings.Commands, req.Commands) {
		return http.StatusForbidden, execgate.ErrUnavailable
	}

	d.settings.Signup = req.Signup
	d.settings.CreateUserDir = req.CreateUserDir
	d.settings.MinimumPasswordLength = req.MinimumPasswordLength
	d.settings.UserHomeBasePath = req.UserHomeBasePath
	d.settings.Defaults = req.Defaults
	d.settings.Rules = req.Rules
	d.settings.Branding = req.Branding
	d.settings.Tus = req.Tus
	d.settings.Shell = req.Shell
	d.settings.Commands = req.Commands
	d.settings.HideLoginButton = req.HideLoginButton

	err = d.store.Settings.SaveApproved(d.settings, accountWriteApproval(d, 0))
	if errors.Is(err, fberrors.ErrPermissionDenied) {
		return http.StatusForbidden, nil
	}
	return errToStatus(err), err
})

// addsHooks reports whether next adds a command that the current settings do
// not already contain. Removing or reordering existing hooks stays possible so
// an operator can clean up a configuration inherited from another build.
func addsHooks(current, next map[string][]string) bool {
	for event, commands := range next {
		for _, command := range commands {
			if !slices.Contains(current[event], command) {
				return true
			}
		}
	}
	return false
}
