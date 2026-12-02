package fbhttp

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/users"
)

var (
	NonModifiableFieldsForNonAdmin = []string{"Username", "Scope", "LockPassword", "Perm", "Commands", "Rules"}
)

type modifyUserRequest struct {
	modifyRequest
	Data *users.User `json:"data"`
}

func authorizeUserChange(d *data, action string, target uint, epoch uint64, password, proof string) (int, error) {
	if d.settings.AuthMethod != auth.MethodJSONAuth {
		return 0, nil
	}
	if d.keyAuth.fresh(d, keyAction{Action: action, TargetID: target}, epoch, password, proof) {
		return 0, nil
	}
	if d.user.HasSecurityKeys {
		return http.StatusForbidden, nil
	}
	return http.StatusBadRequest, fberrors.ErrCurrentPasswordIncorrect
}

func getUserID(r *http.Request) (uint, error) {
	vars := mux.Vars(r)
	i, err := strconv.ParseUint(vars["id"], 10, 0)
	if err != nil {
		return 0, err
	}
	return uint(i), err
}

func getUser(_ http.ResponseWriter, r *http.Request) (*modifyUserRequest, error) {
	if r.Body == nil {
		return nil, fberrors.ErrEmptyRequest
	}

	req := &modifyUserRequest{}
	err := json.NewDecoder(r.Body).Decode(req)
	if err != nil || req.Data == nil || req.Data.ID != 0 && r.Method == http.MethodPost {
		if err == nil {
			return nil, fberrors.ErrInvalidDataType
		}
		return nil, err
	}

	if req.What != "user" {
		return nil, fberrors.ErrInvalidDataType
	}

	return req, nil
}

func withSelfOrAdmin(fn handleFunc) handleFunc {
	return withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		id, err := getUserID(r)
		if err != nil {
			return http.StatusInternalServerError, err
		}

		if d.user.ID != id && !d.user.Perm.Admin {
			return http.StatusForbidden, nil
		}

		d.raw = id
		return fn(w, r, d)
	})
}

var usersGetHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	users, err := d.store.Users.Gets(d.server.Root, d.server.FollowExternalSymlinks)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	for _, u := range users {
		u.Password = ""
	}

	sort.Slice(users, func(i, j int) bool {
		return users[i].ID < users[j].ID
	})

	return renderJSON(w, r, users)
})

var userGetHandler = withSelfOrAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	u, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, d.raw.(uint))
	if errors.Is(err, fberrors.ErrNotExist) {
		return http.StatusNotFound, err
	}

	if err != nil {
		return http.StatusInternalServerError, err
	}

	u.Password = ""
	if !d.user.Perm.Admin {
		u.Scope = ""
	}
	return renderJSON(w, r, u)
})

var userDeleteHandler = withSelfOrAdmin(func(_ http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if r.Body == nil {
		return http.StatusBadRequest, fberrors.ErrEmptyRequest
	}

	var body struct {
		CurrentPassword string `json:"current_password"`
		Proof           string `json:"proof"`
	}

	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return http.StatusBadRequest, err
	}

	target := d.raw.(uint)
	var epoch uint64
	if d.store.SecurityKeys != nil {
		var err error
		epoch, err = keyTargetEpoch(d, target)
		if err != nil {
			return errToStatus(err), err
		}
	}
	if code, err := authorizeUserChange(d, "delete-user", target, epoch, body.CurrentPassword, body.Proof); code != 0 {
		return code, err
	}

	var err error
	if d.store.SecurityKeys != nil {
		err = d.store.SecurityKeys.DeleteApproved(accountWriteApproval(d, epoch), target)
	} else {
		err = d.store.Users.Delete(target)
	}
	if err != nil {
		if errors.Is(err, users.ErrStaleSecurityState) || errors.Is(err, fberrors.ErrPermissionDenied) {
			return securityKeyChangeError(err)
		}
		return errToStatus(err), err
	}

	return http.StatusOK, nil
})

var userPostHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	req, err := getUser(w, r)
	if err != nil {
		return http.StatusBadRequest, err
	}

	if code, err := authorizeUserChange(d, "create-user", 0, 0, req.CurrentPassword, req.Proof); code != 0 {
		return code, err
	}

	if len(req.Which) != 0 {
		return http.StatusBadRequest, nil
	}
	if req.Data.RequireSecurityKey {
		return http.StatusBadRequest, nil
	}

	if req.Data.Password == "" {
		return http.StatusBadRequest, fberrors.ErrEmptyPassword
	}

	req.Data.Password, err = users.ValidateAndHashPwd(req.Data.Password, d.settings.MinimumPasswordLength)
	if err != nil {
		return http.StatusBadRequest, err
	}

	if req.Data.Perm.Share && !req.Data.Perm.Download {
		return http.StatusBadRequest, fberrors.ErrShareRequiresDownload
	}

	userHome, err := d.settings.MakeUserDir(req.Data.Username, req.Data.Scope, d.server.Root)
	if err != nil {
		log.Printf("create user: failed to mkdir user home dir: [%s]", userHome)
		return http.StatusInternalServerError, err
	}
	req.Data.Scope = userHome
	log.Printf("user: %s, home dir: [%s].", req.Data.Username, userHome)

	if d.store.SecurityKeys != nil {
		err = d.store.SecurityKeys.InsertApproved(accountWriteApproval(d, 0), req.Data)
	} else {
		err = d.store.Users.Save(req.Data)
	}
	if err != nil {
		if errors.Is(err, fberrors.ErrPermissionDenied) {
			return http.StatusForbidden, nil
		}
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Location", "/settings/users/"+strconv.FormatUint(uint64(req.Data.ID), 10))
	return http.StatusCreated, nil
})

var userPutHandler = withSelfOrAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	req, err := getUser(w, r)
	if err != nil {
		return http.StatusBadRequest, err
	}

	target := d.raw.(uint)
	if req.Data.ID != target {
		return http.StatusBadRequest, nil
	}
	var targetUser *users.User
	needsProof := len(req.Which) == 0
	updateKeyRequirement := false
	for _, field := range req.Which {
		switch strings.ToLower(field) {
		case "requiresecuritykey":
			if len(req.Which) != 1 {
				return http.StatusBadRequest, nil
			}
			if d.keyAuth == nil || !d.user.HasSecurityKeys || d.user.ID == target && d.user.LockPassword {
				return http.StatusForbidden, nil
			}
			updateKeyRequirement, needsProof = true, true
		case "locale", "hidedotfiles", "singleclick", "redirectaftercopymove", "dateformat", "aceeditortheme", "viewmode", "sorting":
		default:
			needsProof = true
		}
	}
	if needsProof {
		targetUser, err = d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, target)
		if err != nil {
			return errToStatus(err), err
		}
		req.Data.SessionVersion = targetUser.SessionVersion
		action := "update-user"
		if updateKeyRequirement {
			action = "update-key-requirement"
		}
		if code, err := authorizeUserChange(d, action, target, targetUser.SessionVersion, req.CurrentPassword, req.Proof); code != 0 {
			return code, err
		}
	}

	if updateKeyRequirement {
		req.Which[0] = "RequireSecurityKey"
	}

	for _, field := range req.Which {
		if strings.ToLower(field) == "perm" || strings.ToLower(field) == "all" {
			if req.Data.Perm.Share && !req.Data.Perm.Download {
				return http.StatusBadRequest, fberrors.ErrShareRequiresDownload
			}
		}
	}

	if len(req.Which) == 0 || (len(req.Which) == 1 && strings.EqualFold(req.Which[0], "all")) {
		if !d.user.Perm.Admin {
			return http.StatusForbidden, nil
		}

		if req.Data.Password != "" {
			if targetUser.KeyOnly {
				return http.StatusConflict, users.ErrKeyOnlyAccount
			}
			if targetUser.HasSecurityKeys && !d.user.HasSecurityKeys {
				return http.StatusForbidden, nil
			}
			req.Data.Password, err = users.ValidateAndHashPwd(req.Data.Password, d.settings.MinimumPasswordLength)
			if err != nil {
				return http.StatusBadRequest, err
			}
		} else {
			req.Data.Password = targetUser.Password
		}

		req.Which = []string{}
	}

	for k, v := range req.Which {
		v = cases.Title(language.English, cases.NoLower).String(v)
		req.Which[k] = v

		if v == "Password" {
			if targetUser.KeyOnly {
				return http.StatusConflict, users.ErrKeyOnlyAccount
			}
			if targetUser.HasSecurityKeys && !d.user.HasSecurityKeys {
				return http.StatusForbidden, nil
			}
			if !d.user.Perm.Admin && d.user.LockPassword {
				return http.StatusForbidden, nil
			}

			req.Data.Password, err = users.ValidateAndHashPwd(req.Data.Password, d.settings.MinimumPasswordLength)
			if err != nil {
				return http.StatusBadRequest, err
			}
		}

		for _, f := range NonModifiableFieldsForNonAdmin {
			if !d.user.Perm.Admin && v == f {
				return http.StatusForbidden, nil
			}
		}
	}

	err = d.store.Share.WithPathMutation(func() error {
		if needsProof && d.store.SecurityKeys != nil {
			return d.store.SecurityKeys.UpdateApproved(accountWriteApproval(d, targetUser.SessionVersion), req.Data, req.Which...)
		}
		return d.store.Users.Update(req.Data, req.Which...)
	})
	if err != nil {
		if errors.Is(err, fberrors.ErrPermissionDenied) || errors.Is(err, fberrors.ErrInvalidDataType) {
			return securityKeyChangeError(err)
		}
		if errors.Is(err, users.ErrStaleSecurityState) || errors.Is(err, users.ErrKeyOnlyAccount) {
			return http.StatusConflict, err
		}
		return http.StatusInternalServerError, err
	}

	if updateKeyRequirement {
		change := "require-security-key"
		if !req.Data.RequireSecurityKey {
			change = "allow-password-login"
		}
		d.recordEntry(r, audit.Entry{Action: audit.ActionUserUpdate, Path: targetUser.Username, Destination: change, Success: true}, d.user)
	}
	return http.StatusOK, nil
})
