package fbhttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/filebrowser/filebrowser/v2/audit"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/fileutils"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/spf13/afero"
)

const maxTextEncodingBytes = 10 << 20 // 10 MiB

// openRegularFile verifies the object immediately before and after opening it.
// The second check closes the stat/open race in which a regular file is swapped
// for a device, FIFO, or directory after FileInfo has classified it. Readers
// that buffer or parse content must never consume special files.
func openRegularFile(file *files.FileInfo) (afero.File, error) {
	info, err := file.Fs.Stat(file.Path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file: %w", fberrors.ErrInvalidRequestParams)
	}

	fd, err := file.Fs.Open(file.Path)
	if err != nil {
		return nil, err
	}
	info, err = fd.Stat()
	if err != nil {
		_ = fd.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = fd.Close()
		return nil, fmt.Errorf("refusing non-regular file: %w", fberrors.ErrInvalidRequestParams)
	}
	return fd, nil
}

var resourceGetHandler = withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	file, err := files.NewFileInfo(&files.FileOptions{
		Fs:         d.user.Fs,
		Path:       slashClean(r.URL.Path),
		Modify:     d.user.Perm.Modify,
		Expand:     true,
		ReadHeader: d.server.TypeDetectionByHeader,
		Checker:    d,
		Content:    d.user.Perm.Download,
	})
	if err != nil {
		return errToStatus(err), err
	}

	encoding := r.Header.Get("X-Encoding")
	if file.IsDir {
		file.Sorting = d.user.Sorting
		file.ApplySort()
		return renderJSON(w, r, file)
	} else if encoding == "true" {
		if !d.user.Perm.Download {
			return http.StatusAccepted, nil
		}
		if file.Type != "text" {
			return renderJSON(w, r, file)
		}

		f, err := openRegularFile(file)
		if err != nil {
			return errToStatus(err), err
		}
		defer f.Close()

		data, err := io.ReadAll(io.LimitReader(f, maxTextEncodingBytes+1))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if len(data) > maxTextEncodingBytes {
			return http.StatusRequestEntityTooLarge, nil
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, err = w.Write(data)
		return 0, err
	}

	if checksum := r.URL.Query().Get("checksum"); checksum != "" {
		if !d.user.Perm.Download {
			return http.StatusAccepted, nil
		}

		err := file.Checksum(checksum)
		if errors.Is(err, fberrors.ErrInvalidOption) {
			return http.StatusBadRequest, nil
		} else if err != nil {
			return http.StatusInternalServerError, err
		}

		// do not waste bandwidth if we just want the checksum
		file.Content = ""
	}

	return renderJSON(w, r, file)
})

// withUploadCacheLease serializes normal resource mutations with TUS creation,
// PATCH, and deletion. It records the pre-mutation real path, because a rename
// or replacement can make the request pathname resolve to a different object
// before the stale upload entry is invalidated.
func withUploadCacheLease(cache UploadCache, next handleFunc) handleFunc {
	return withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		return withUploadLease(r.Context(), cache, func() (int, error) {
			var realPath string
			if file, err := files.NewFileInfo(&files.FileOptions{Fs: d.user.Fs, Path: slashClean(r.URL.Path), Modify: d.user.Perm.Modify, Expand: false, ReadHeader: false, Checker: d}); err == nil {
				realPath = file.RealPath()
			}
			status, err := next(w, r, d)
			if status < http.StatusBadRequest && realPath != "" {
				cache.InvalidatePathPrefix(realPath)
			}
			return status, err
		})
	})
}

func resourceDeleteHandler(fileCache FileCache, uploadCaches ...UploadCache) handleFunc {
	var uploadCache UploadCache
	if len(uploadCaches) != 0 {
		uploadCache = uploadCaches[0]
	}
	return withAudit(describePathAudit(audit.ActionDelete, ""), withUser(func(_ http.ResponseWriter, r *http.Request, d *data) (int, error) {
		if r.URL.Path == "/" || !d.user.Perm.Delete {
			return http.StatusForbidden, nil
		}

		file, err := files.NewFileInfo(&files.FileOptions{
			Fs:         d.user.Fs,
			Path:       slashClean(r.URL.Path),
			Modify:     d.user.Perm.Modify,
			Expand:     false,
			ReadHeader: d.server.TypeDetectionByHeader,
			Checker:    d,
		})
		if err != nil {
			return errToStatus(err), err
		}

		if err = checkDescendants(d, r.URL.Path, ""); err != nil {
			return errToStatus(err), err
		}

		// delete thumbnails
		err = delThumbs(r.Context(), fileCache, file)
		if err != nil {
			return errToStatus(err), err
		}

		err = d.RunHook(func() error {
			return mutateRevokingShares(d, file.Path, func() error {
				return d.user.Fs.RemoveAll(slashClean(r.URL.Path))
			})
		}, "delete", r.URL.Path, "", d.user)

		if err != nil {
			return errToStatus(err), err
		}

		if uploadCache != nil {
			uploadCache.InvalidatePathPrefix(file.RealPath())
		}

		return http.StatusNoContent, nil
	}))
}

func resourcePostHandler(fileCache FileCache, uploadCaches ...UploadCache) handleFunc {
	var uploadCache UploadCache
	if len(uploadCaches) != 0 {
		uploadCache = uploadCaches[0]
	}
	describe := func(d *data, r *http.Request) audit.Entry {
		entry := audit.Entry{Path: slashClean(r.URL.Path)}
		if strings.HasSuffix(r.URL.Path, "/") {
			entry.Action = audit.ActionMkdir
			return entry
		}
		entry.Action = audit.ActionUpload
		if info, err := d.user.Fs.Stat(slashClean(r.URL.Path)); err == nil && info.Mode().IsRegular() {
			entry.Size = int64Ptr(info.Size())
		}
		return entry
	}
	return withAudit(describe, withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		if !d.user.Perm.Create || !d.Check(r.URL.Path) {
			return http.StatusForbidden, nil
		}

		// Directories creation on POST.
		if strings.HasSuffix(r.URL.Path, "/") {
			err := d.RunHook(func() error {
				return d.user.Fs.MkdirAll(slashClean(r.URL.Path), d.settings.DirMode)
			}, "upload", r.URL.Path, "", d.user)
			return errToStatus(err), err
		}

		file, err := files.NewFileInfo(&files.FileOptions{
			Fs:         d.user.Fs,
			Path:       slashClean(r.URL.Path),
			Modify:     d.user.Perm.Modify,
			Expand:     false,
			ReadHeader: d.server.TypeDetectionByHeader,
			Checker:    d,
		})
		if err == nil {
			if file.IsDir {
				return http.StatusBadRequest, fmt.Errorf("cannot upload to a directory %s", file.RealPath())
			}
			if r.URL.Query().Get("override") != "true" {
				return http.StatusConflict, nil
			}

			// Permission for overwriting the file
			if !d.user.Perm.Modify {
				return http.StatusForbidden, nil
			}
			if uploadCache != nil {
				uploadCache.InvalidatePathPrefix(file.RealPath())
			}

			err = delThumbs(r.Context(), fileCache, file)
			if err != nil {
				return errToStatus(err), err
			}

		}

		err = d.RunHook(func() error {
			info, writeErr := writeFile(d.user.Fs, slashClean(r.URL.Path), r.Body, d.settings.FileMode, d.settings.DirMode)
			if writeErr != nil {
				return writeErr
			}

			etag := fmt.Sprintf(`"%x%x"`, info.ModTime().UnixNano(), info.Size())
			w.Header().Set("ETag", etag)
			return nil
		}, "upload", r.URL.Path, "", d.user)

		if err != nil && file == nil {
			// A failed new-file upload may leave a partial file behind. Do not
			// recursively remove a request path: it may be an existing directory
			// or have been replaced concurrently.
			_ = d.user.Fs.Remove(slashClean(r.URL.Path))
		}

		return errToStatus(err), err
	}))
}

var resourcePutHandler = withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if !d.user.Perm.Modify || !d.Check(r.URL.Path) {
		return http.StatusForbidden, nil
	}

	// Only allow PUT for files.
	if strings.HasSuffix(r.URL.Path, "/") {
		return http.StatusMethodNotAllowed, nil
	}

	exists, err := afero.Exists(d.user.Fs, slashClean(r.URL.Path))
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if !exists {
		return http.StatusNotFound, nil
	}

	err = d.RunHook(func() error {
		info, writeErr := writeFile(d.user.Fs, slashClean(r.URL.Path), r.Body, d.settings.FileMode, d.settings.DirMode)
		if writeErr != nil {
			return writeErr
		}

		etag := fmt.Sprintf(`"%x%x"`, info.ModTime().UnixNano(), info.Size())
		w.Header().Set("ETag", etag)
		return nil
	}, "save", r.URL.Path, "", d.user)

	return errToStatus(err), err
})

func resourcePatchHandler(fileCache FileCache) handleFunc {
	describe := func(_ *data, r *http.Request) audit.Entry {
		action := r.URL.Query().Get("action")
		if action != audit.ActionRename && action != audit.ActionCopy {
			action = audit.ActionRename
		}
		return audit.Entry{
			Action:      action,
			Path:        slashClean(r.URL.Path),
			Destination: slashClean(r.URL.Query().Get("destination")),
		}
	}
	return withAudit(describe, withUser(func(_ http.ResponseWriter, r *http.Request, d *data) (int, error) {
		src := slashClean(r.URL.Path)
		rawDestination, err := url.QueryUnescape(r.URL.Query().Get("destination"))
		if err != nil {
			return http.StatusBadRequest, err
		}
		dst := slashClean(rawDestination)
		action := r.URL.Query().Get("action")
		if !d.Check(src) || !d.Check(dst) {
			return http.StatusForbidden, nil
		}
		if dst == "/" || src == "/" {
			return http.StatusForbidden, nil
		}

		err = checkParent(src, dst)
		if err != nil {
			return http.StatusBadRequest, err
		}

		srcInfo, _ := d.user.Fs.Stat(src)
		dstInfo, _ := d.user.Fs.Stat(dst)
		same := os.SameFile(srcInfo, dstInfo)

		if action != "rename" || !same {
			override := r.URL.Query().Get("override") == "true"
			rename := r.URL.Query().Get("rename") == "true"
			if !override && !rename {
				if _, err = d.user.Fs.Stat(dst); err == nil {
					return http.StatusConflict, nil
				}
			}
			if rename {
				dst = slashClean(addVersionSuffix(dst, d.user.Fs))
			}

			if override && !d.user.Perm.Modify {
				return http.StatusForbidden, nil
			}
		}

		if action == "copy" {
			err = checkCopyDescendants(d, src, dst)
		} else {
			err = checkDescendants(d, src, dst)
		}
		if err != nil {
			return errToStatus(err), err
		}

		err = d.RunHook(func() error {
			return patchAction(r.Context(), action, src, dst, d, fileCache)
		}, action, src, dst, d.user)

		return errToStatus(err), err
	}))
}

// checkDescendants reports an error if the rules deny any path inside the src
// tree or, when dst is not empty, the location that tree would land on. The
// handlers only authorize the root of the operation, but recursive operations
// also need to respect rules for the children of allowed directories.
func checkDescendants(d *data, src, dst string) error {
	return checkTreeRules(d, d.user.Fs, src, dst)
}

// Copy follows the root with Stat. Below it, CopyDir classifies directory
// entries without following links. Use the same distinction when walking rules.
type copyWalkFs struct {
	afero.Fs
	root string
}

func (f copyWalkFs) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	if name != f.root {
		if lstater, ok := f.Fs.(afero.Lstater); ok {
			return lstater.LstatIfPossible(name)
		}
	}
	info, err := f.Stat(name)
	return info, false, err
}

func checkCopyDescendants(d *data, src, dst string) error {
	return checkTreeRules(d, copyWalkFs{Fs: d.user.Fs, root: src}, src, dst)
}

func checkTreeRules(d *data, fs afero.Fs, src, dst string) error {
	if len(d.settings.Rules) == 0 && len(d.user.Rules) == 0 {
		return nil
	}

	return afero.Walk(fs, src, func(fPath string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if !d.CheckRules(fPath) {
			return fberrors.ErrPermissionDenied
		}

		if dst == "" {
			return nil
		}

		rel, err := filepath.Rel(src, fPath)
		if err != nil {
			return err
		}

		if !d.CheckRules(filepath.Join(dst, rel)) {
			return fberrors.ErrPermissionDenied
		}

		return nil
	})
}

func checkParent(src, dst string) error {
	rel, err := filepath.Rel(src, dst)
	if err != nil {
		return err
	}

	rel = filepath.ToSlash(rel)
	if !strings.HasPrefix(rel, "../") && rel != ".." && rel != "." {
		return fberrors.ErrSourceIsParent
	}

	return nil
}

func addVersionSuffix(source string, afs afero.Fs) string {
	counter := 1
	dir, name := path.Split(source)
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)

	for {
		if _, err := afs.Stat(source); err != nil {
			break
		}
		renamed := fmt.Sprintf("%s(%d)%s", base, counter, ext)
		source = path.Join(dir, renamed)
		counter++
	}

	return source
}

func writeFile(afs afero.Fs, dst string, in io.Reader, fileMode, dirMode fs.FileMode) (os.FileInfo, error) {
	dir, _ := path.Split(dst)
	err := afs.MkdirAll(dir, dirMode)
	if err != nil {
		return nil, err
	}

	file, err := afs.OpenFile(dst, os.O_RDWR|os.O_CREATE|os.O_TRUNC, fileMode)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	_, err = io.Copy(file, in)
	if err != nil {
		return nil, err
	}

	// Sync the file to ensure all data is written to storage.
	// to prevent file corruption.
	if err := file.Sync(); err != nil {
		return nil, err
	}

	// Gets the info about the file.
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	return info, nil
}

func delThumbs(ctx context.Context, fileCache FileCache, file *files.FileInfo) error {
	for _, previewSizeName := range PreviewSizeNames() {
		size, _ := ParsePreviewSize(previewSizeName)
		if err := fileCache.Delete(ctx, previewCacheKey(file, size)); err != nil {
			return err
		}
	}

	return nil
}

func patchAction(ctx context.Context, action, src, dst string, d *data, fileCache FileCache) error {
	switch action {
	case "copy":
		if !d.user.Perm.Create {
			return fberrors.ErrPermissionDenied
		}

		// A before-copy hook may change the tree after the initial check.
		if d.server.EnableExec {
			if err := checkCopyDescendants(d, src, dst); err != nil {
				return err
			}
		}
		return fileutils.Copy(d.user.Fs, src, dst, d.settings.FileMode, d.settings.DirMode)
	case "rename":
		if !d.user.Perm.Rename {
			return fberrors.ErrPermissionDenied
		}
		file, err := files.NewFileInfo(&files.FileOptions{
			Fs:         d.user.Fs,
			Path:       slashClean(src),
			Modify:     d.user.Perm.Modify,
			Expand:     false,
			ReadHeader: false,
			Checker:    d,
		})
		if err != nil {
			return err
		}

		// delete thumbnails
		err = delThumbs(ctx, fileCache, file)
		if err != nil {
			return err
		}

		return mutateRevokingShares(d, file.Path, func() error {
			return fileutils.MoveFile(d.user.Fs, file.Path, dst, d.settings.FileMode, d.settings.DirMode, func() error {
				return checkCopyDescendants(d, file.Path, dst)
			})
		})
	default:
		return fmt.Errorf("unsupported action %s: %w", action, fberrors.ErrInvalidRequestParams)
	}
}

// RecursiveEntry is a single file/directory entry returned by the recursive listing endpoint.
type RecursiveEntry struct {
	Path    string    `json:"path"`
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modified"`
	IsDir   bool      `json:"isDir"`
}

// resourceGetRecursiveHandler returns a flat list of every file and directory
// under the requested path, walking the tree recursively on the server side
// so the client only needs a single HTTP call.
var resourceGetRecursiveHandler = withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	rootPath := slashClean(r.URL.Path)
	if rootPath == "" {
		rootPath = "/"
	}

	// Make sure the root itself exists and is a directory.
	info, err := d.user.Fs.Stat(rootPath)
	if err != nil {
		return errToStatus(err), err
	}
	if !info.IsDir() {
		return http.StatusBadRequest, fmt.Errorf("path is not a directory")
	}

	entries := make([]RecursiveEntry, 0)

	err = afero.Walk(d.user.Fs, rootPath, func(fPath string, info os.FileInfo, err error) error {
		// Walking a large tree is expensive, and every entry is stat'ed through
		// the scoped filesystem. Stop as soon as nobody is waiting for the
		// answer instead of finishing the walk for a client that has gone.
		if ctxErr := r.Context().Err(); ctxErr != nil {
			return ctxErr
		}

		if err != nil {
			return nil // skip entries we cannot read
		}

		// Skip the root directory itself.
		if fPath == rootPath {
			return nil
		}

		// Respect user rules.
		if !d.Check(fPath) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		entries = append(entries, RecursiveEntry{
			// afero.Walk joins paths with the OS separator, so on Windows fPath
			// uses backslashes. The web API contract is forward slashes, so
			// normalize it here (mirrors search/search.go).
			Path:    filepath.ToSlash(fPath),
			Name:    info.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
			IsDir:   info.IsDir(),
		})
		return nil
	})
	if err != nil {
		// Once the request is done there is nobody left to answer, whatever the
		// walk reported. Asking for a status here only produces a second header
		// write on a connection that is already gone.
		if r.Context().Err() != nil {
			return 0, err
		}
		return http.StatusInternalServerError, err
	}

	return renderJSON(w, r, entries)
})

type DiskUsageResponse struct {
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

var diskUsage = withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	file, err := files.NewFileInfo(&files.FileOptions{
		Fs:         d.user.Fs,
		Path:       slashClean(r.URL.Path),
		Modify:     d.user.Perm.Modify,
		Expand:     false,
		ReadHeader: false,
		Checker:    d,
		Content:    false,
	})
	if err != nil {
		return errToStatus(err), err
	}
	fPath := file.RealPath()
	if !file.IsDir {
		return renderJSON(w, r, &DiskUsageResponse{
			Total: 0,
			Used:  0,
		})
	}

	usage, err := disk.UsageWithContext(r.Context(), fPath)
	if err != nil {
		return errToStatus(err), err
	}
	return renderJSON(w, r, &DiskUsageResponse{
		Total: usage.Total,
		Used:  usage.Used,
	})
})
