package fbhttp

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/share"
	"golang.org/x/crypto/bcrypt"
)

func withHashFile(download bool, fn handleFunc) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		id, ifPath := ifPathWithName(r)
		link, err := d.store.Share.GetByHash(id)
		if err != nil {
			return errToStatus(err), err
		}
		if link.PasswordHash != "" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if ticket := r.URL.Query().Get(shareTicketParam); download && ticket != "" {
				if d.shareDownloads == nil || len(ticket) != base64.RawURLEncoding.EncodedLen(32) {
					return http.StatusUnauthorized, nil
				}
				target := shareDownloadTarget(r, link.Hash, ifPath)
				if d.shareDownloads.take(ticket, target) {
					d.shareDownloadTicket, d.shareDownloadTarget = ticket, target
				} else if !d.shareDownloads.allowRetry(r, d.settings.Key, ticket, target) {
					return http.StatusUnauthorized, nil
				}
			} else if status, err := authenticateSharePassword(r, link); status != 0 || err != nil {
				return status, err
			}
			d.shareHasPassword = true
		}

		user, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, link.UserID)
		if err != nil {
			return errToStatus(err), err
		}

		if !user.Perm.Share || !user.Perm.Download {
			return http.StatusForbidden, nil
		}

		d.user = user
		d.shareHash = link.Hash

		file, err := files.NewFileInfo(&files.FileOptions{
			Fs:         d.user.Fs,
			Path:       link.Path,
			Modify:     d.user.Perm.Modify,
			Expand:     false,
			ReadHeader: d.server.TypeDetectionByHeader,
			CalcImgRes: d.server.TypeDetectionByHeader,
			Checker:    d,
		})
		if err != nil {
			return errToStatus(err), err
		}

		// A single-file share already names exactly one object in the owner's
		// scoped filesystem. Keep its original rule path without rebasing.
		if !file.IsDir {
			d.raw = file
			return fn(w, r, d)
		}

		// Resolve the share root in the owner's scope before rebasing. Rebase
		// onto that same target and keep the original spelling for alias rules.
		basePath := slashClean(link.Path)
		d.checkerPrefix = basePath
		if resolved, ok := d.resolvedRulePath(basePath); ok {
			if resolved != basePath {
				if !d.matchRules(resolved) {
					return http.StatusForbidden, nil
				}
				d.checkerRoot = resolved
				basePath = resolved
			}
		} else if !d.server.FollowExternalSymlinks && files.BasePath(d.user.Fs) != nil {
			return http.StatusForbidden, nil
		}

		// set fs root to the shared folder. Unless external symlinks are
		// explicitly allowed, this is a ScopedFs (not a bare BasePathFs) so the
		// share is also symlink-confined: a link inside the shared subtree that
		// points elsewhere in the owner's scope — outside the share — must not be
		// followed.
		d.checkerFs = d.user.Fs
		d.user.Fs = files.NewFs(d.user.Fs, basePath, d.server.FollowExternalSymlinks)

		file, err = files.NewFileInfo(&files.FileOptions{
			Fs:      d.user.Fs,
			Path:    ifPath,
			Modify:  d.user.Perm.Modify,
			Expand:  true,
			Checker: d,
		})
		if err != nil {
			return errToStatus(err), err
		}

		if file.IsDir {
			// extract name from the last directory in the path
			name := filepath.Base(strings.TrimRight(link.Path, string(filepath.Separator)))
			file.Name = name
		}

		d.raw = file
		return fn(w, r, d)
	}
}

// ref to https://github.com/filebrowser/filebrowser/pull/727
// `/api/public/dl/MEEuZK-v/file-name.txt` for old browsers to save file with correct name
func ifPathWithName(r *http.Request) (id, filePath string) {
	pathElements := strings.Split(r.URL.Path, "/")
	// prevent maliciously constructed parameters like `/api/public/dl/XZzCDnK2_not_exists_hash_name`
	// len(pathElements) will be 1, and golang will panic `runtime error: index out of range`

	switch len(pathElements) {
	case 1:
		return r.URL.Path, "/"
	default:
		// Public share routes do not pass through withUser, so canonicalize the
		// share-relative path here instead.
		return pathElements[0], slashClean(path.Join(pathElements[1:]...))
	}
}

var publicShareHandler = withHashFile(false, func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	file := d.raw.(*files.FileInfo)

	if file.IsDir {
		file.Sorting = files.Sorting{By: "name", Asc: false}
		file.ApplySort()
	}

	return renderJSON(w, r, struct {
		*files.FileInfo
		HasPassword bool `json:"hasPassword,omitempty"`
	}{file, d.shareHasPassword})
})

var publicDlHandler = withAudit(describePublicDownload, withHashFile(true, func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	file := d.raw.(*files.FileInfo)
	if !file.IsDir {
		cacheControl := "private"
		if d.shareHasPassword {
			cacheControl = "no-store"
		}
		if d.shareDownloadTicket != "" {
			d.shareDownloads.setRetryCookie(w, r, d)
		}
		return rawFileHandler(w, r, file, cacheControl)
	}

	return rawDirHandler(w, r, d, file)
}))

func authenticateSharePassword(r *http.Request, l *share.Link) (int, error) {
	password := r.Header.Get("X-SHARE-PASSWORD")
	password, err := url.QueryUnescape(password)
	if err != nil {
		return http.StatusUnauthorized, nil
	}
	if password == "" {
		return http.StatusUnauthorized, nil
	}
	if err := bcrypt.CompareHashAndPassword([]byte(l.PasswordHash), []byte(password)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return http.StatusUnauthorized, nil
		}
		return 0, err
	}

	return 0, nil
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"OK"}`))
}
