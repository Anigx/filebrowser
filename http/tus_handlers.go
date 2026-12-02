package fbhttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/spf13/afero"
)

// maxPatchDrainBytes bounds how much of a rejected PATCH body is discarded to
// keep the connection reusable. It comfortably covers a default-sized chunk;
// beyond that the body is not worth reading just to throw away.
const maxPatchDrainBytes = 32 << 20 // 32MB

// maxTusPatchBytes leaves a 5 MiB margin under Cloudflare's nominal 100 MB
// proxied-request body limit. The browser uses the same 95 MiB cap.
const maxTusPatchBytes = 95 << 20

// drainRequestBody discards what the client already put on the wire for a
// request the handler answered without reading. net/http only drains 256KiB on
// its own before giving up and closing the connection, and a connection closed
// while the client is still streaming a chunk reaches the browser as a transport
// error instead of the status we replied with. The client then cannot tell a
// conflict from a network fault, retries blindly, and the upload stalls.
func drainRequestBody(r *http.Request) {
	if r.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxPatchDrainBytes))
}

// keepUploadActive periodically touches the cache entry to prevent eviction during transfer
func keepUploadActive(cache UploadCache, filePath string) func() {
	stop := make(chan bool)

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				cache.Touch(filePath)
			}
		}
	}()

	return func() {
		close(stop)
	}
}

func tusPostHandler(cache UploadCache) handleFunc {
	return withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		return withUploadLease(r.Context(), d.server.Root, cache, func(check uploadFence) (int, error) {
			return tusPostUpload(w, r, d, cache, check)
		})
	})
}

func tusPostUpload(w http.ResponseWriter, r *http.Request, d *data, cache UploadCache, check uploadFence) (int, error) {
	if !d.user.Perm.Create || !d.Check(r.URL.Path) {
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
	switch {
	case errors.Is(err, afero.ErrFileNotFound):
		dirPath := filepath.Dir(slashClean(r.URL.Path))
		if _, statErr := d.user.Fs.Stat(dirPath); os.IsNotExist(statErr) {
			if err := check(); err != nil {
				return http.StatusConflict, err
			}
			if mkdirErr := d.user.Fs.MkdirAll(dirPath, d.settings.DirMode); mkdirErr != nil {
				return http.StatusInternalServerError, err
			}
		}
	case err != nil:
		return errToStatus(err), err
	}

	fileFlags := os.O_CREATE | os.O_WRONLY

	// if file exists
	if file != nil {
		if file.IsDir {
			return http.StatusBadRequest, fmt.Errorf("cannot upload to a directory %s", file.RealPath())
		}

		// Existing files will remain untouched unless explicitly instructed to override
		if r.URL.Query().Get("override") != "true" {
			return http.StatusConflict, nil
		}

		// Permission for overwriting the file
		if !d.user.Perm.Modify {
			return http.StatusForbidden, nil
		}

		fileFlags |= os.O_TRUNC
	}

	if err := check(); err != nil {
		return http.StatusConflict, err
	}
	openFile, err := d.user.Fs.OpenFile(slashClean(r.URL.Path), fileFlags, d.settings.FileMode)
	if err != nil {
		return errToStatus(err), err
	}
	defer openFile.Close()

	file, err = files.NewFileInfo(&files.FileOptions{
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

	uploadLength, err := getUploadLength(r)
	if err != nil || uploadLength < 0 {
		return http.StatusBadRequest, fmt.Errorf("invalid upload length: %w", err)
	}

	// Enables the user to utilize the PATCH endpoint for uploading file data.
	// The removal callback deletes an abandoned upload through the user's
	// scoped filesystem, so eviction cannot follow a symlink out of scope.
	uploadPath := slashClean(r.URL.Path)
	objectID, err := uploadObjectID(file)
	if err != nil {
		return http.StatusConflict, err
	}
	if err := check(); err != nil {
		return http.StatusConflict, err
	}
	cache.Register(file.RealPath(), uploadLength, objectID, func() error {
		return d.user.Fs.Remove(uploadPath)
	})

	basePath := "/" + strings.Trim(strings.TrimSpace(d.server.BaseURL), "/")
	if basePath == "/" {
		basePath = ""
	}

	w.Header().Set("Location", basePath+"/api/tus"+r.URL.EscapedPath())
	return http.StatusCreated, nil
}

func tusHeadHandler(cache UploadCache) handleFunc {
	return withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		w.Header().Set("Cache-Control", "no-store")
		if !d.user.Perm.Create || !d.Check(r.URL.Path) {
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

		entry, err := cache.Get(file.RealPath())
		if err != nil {
			return http.StatusNotFound, err
		}
		objectID, err := uploadObjectID(file)
		if err != nil || objectID != entry.objectID {
			return http.StatusNotFound, nil
		}

		w.Header().Set("Upload-Offset", strconv.FormatInt(file.Size, 10))
		w.Header().Set("Upload-Length", strconv.FormatInt(entry.size, 10))

		return http.StatusOK, nil
	})
}

func tusPatchHandler(cache UploadCache) handleFunc {
	return withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		status, err := withUploadLease(r.Context(), d.server.Root, cache, func(check uploadFence) (int, error) {
			return tusPatchUpload(w, r, d, cache, check)
		})
		// A rejected chunk is still a chunk the client is streaming: read what is
		// left of it so the answer reaches the client on a connection that stays
		// usable, instead of being lost to a reset.
		if status >= 400 {
			drainRequestBody(r)
		}
		if errors.Is(err, errUploadLeaseLost) {
			http.Error(w, errUploadLeaseLost.Error(), http.StatusConflict)
			return 0, err
		}
		return status, err
	})
}

// A wrapper without ReadFrom prevents io.Copy from bypassing the check at the
// sink. Check after reading from the network and immediately before each write.
type fencedUploadWriter struct {
	file  io.Writer
	check uploadFence
}

func (w fencedUploadWriter) Write(p []byte) (int, error) {
	if err := w.check(); err != nil {
		return 0, err
	}
	return w.file.Write(p)
}

func tusPatchUpload(w http.ResponseWriter, r *http.Request, d *data, cache UploadCache, check uploadFence) (int, error) {
	if !d.user.Perm.Create || !d.Check(r.URL.Path) {
		return http.StatusForbidden, nil
	}
	if r.Header.Get("Content-Type") != "application/offset+octet-stream" {
		return http.StatusUnsupportedMediaType, nil
	}
	if r.ContentLength > maxTusPatchBytes {
		return http.StatusRequestEntityTooLarge, fmt.Errorf("upload chunk exceeds Cloudflare-safe limit of %d bytes", maxTusPatchBytes)
	}

	uploadOffset, err := getUploadOffset(r)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid upload offset")
	}

	file, err := files.NewFileInfo(&files.FileOptions{
		Fs:         d.user.Fs,
		Path:       slashClean(r.URL.Path),
		Modify:     d.user.Perm.Modify,
		Expand:     false,
		ReadHeader: d.server.TypeDetectionByHeader,
		Checker:    d,
	})

	switch {
	case errors.Is(err, afero.ErrFileNotFound):
		return http.StatusNotFound, nil
	case err != nil:
		return errToStatus(err), err
	}

	entry, err := cache.Get(file.RealPath())
	if err != nil {
		return http.StatusNotFound, err
	}
	objectID, err := uploadObjectID(file)
	if err != nil || objectID != entry.objectID {
		if err := check(); err != nil {
			return http.StatusConflict, err
		}
		cache.Complete(file.RealPath())
		return http.StatusNotFound, nil
	}
	uploadLength := entry.size

	if uploadOffset > uploadLength {
		return http.StatusBadRequest, fmt.Errorf("upload offset %d exceeds declared length %d", uploadOffset, uploadLength)
	}

	// Prevent the upload from being evicted during the transfer
	stop := keepUploadActive(cache, file.RealPath())
	defer stop()

	switch {
	case file.IsDir:
		return http.StatusBadRequest, fmt.Errorf("cannot upload to a directory %s", file.RealPath())
	case file.Size != uploadOffset:
		return http.StatusConflict, fmt.Errorf(
			"%s file size doesn't match the provided offset: %d",
			file.RealPath(),
			uploadOffset,
		)
	}

	if err := check(); err != nil {
		return http.StatusConflict, err
	}
	openFile, err := d.user.Fs.OpenFile(slashClean(r.URL.Path), os.O_WRONLY|os.O_APPEND, d.settings.FileMode)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("could not open file: %w", err)
	}
	defer openFile.Close()

	_, err = openFile.Seek(uploadOffset, 0)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("could not seek file: %w", err)
	}

	// The server closes the request body once the handler returns; closing it
	// here would run before the caller gets to drain a rejected chunk, so every
	// status raised below this point would still cost the connection.
	//
	// Enforce the declared Upload-Length and the per-request cap. Probe for an
	// extra byte separately so lease loss cannot leave an over-length file.
	remaining := uploadLength - uploadOffset
	chunkLimit := remaining
	if chunkLimit > maxTusPatchBytes {
		chunkLimit = maxTusPatchBytes
	}
	writer := fencedUploadWriter{file: openFile, check: check}
	bytesWritten, err := io.CopyBuffer(writer, io.LimitReader(r.Body, chunkLimit), make([]byte, 256<<10))
	if err != nil {
		// The storage lock is still held here, so a successor cannot be writing
		// yet. Drop the unacknowledged prefix so a retry starts at uploadOffset
		// instead of at a partial chunk the client never saw acknowledged.
		if truncErr := openFile.Truncate(uploadOffset); truncErr != nil {
			return http.StatusInternalServerError, fmt.Errorf("could not truncate file after failed write: %w", truncErr)
		}
		if errors.Is(err, errUploadLeaseLost) {
			return http.StatusConflict, err
		}
		return http.StatusInternalServerError, fmt.Errorf("could not write to file: %w", err)
	}
	if bytesWritten == chunkLimit {
		var extra [1]byte
		n, readErr := io.ReadFull(r.Body, extra[:])
		if n != 0 {
			// Roll back the rejected chunk while the storage lock still excludes
			// successors, even if the request lost its Redis lease during the read.
			if truncErr := openFile.Truncate(uploadOffset); truncErr != nil {
				return http.StatusInternalServerError, fmt.Errorf("could not truncate file: %w", truncErr)
			}
			return http.StatusRequestEntityTooLarge, fmt.Errorf("upload chunk exceeds allowed limit of %d bytes", chunkLimit)
		}
		if !errors.Is(readErr, io.EOF) {
			return http.StatusInternalServerError, fmt.Errorf("could not read upload body: %w", readErr)
		}
	}

	if err := check(); err != nil {
		return http.StatusConflict, err
	}
	// Sync the file to ensure all data is written to storage
	// to prevent file corruption.
	if err := openFile.Sync(); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("could not sync file: %w", err)
	}
	if err := check(); err != nil {
		return http.StatusConflict, err
	}

	newOffset := uploadOffset + bytesWritten
	w.Header().Set("Upload-Offset", strconv.FormatInt(newOffset, 10))

	if newOffset >= uploadLength {
		cache.Complete(file.RealPath())
		if err := d.RunHook(func() error { return nil }, "upload", r.URL.Path, "", d.user); err != nil {
			log.Printf("completed TUS upload hook failed: %v", err)
		}
		d.recordEntry(r, audit.Entry{
			Action:  audit.ActionUpload,
			Path:    slashClean(r.URL.Path),
			Size:    int64Ptr(uploadLength),
			Success: true,
		}, d.user)
	}

	return http.StatusNoContent, nil
}

func tusDeleteHandler(cache UploadCache) handleFunc {
	return withUser(func(_ http.ResponseWriter, r *http.Request, d *data) (int, error) {
		return withUploadLease(r.Context(), d.server.Root, cache, func(check uploadFence) (int, error) {
			return tusDeleteUpload(r, d, cache, check)
		})
	})
}

func tusDeleteUpload(r *http.Request, d *data, cache UploadCache, check uploadFence) (int, error) {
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

	entry, err := cache.Get(file.RealPath())
	if err != nil {
		return http.StatusNotFound, err
	}
	objectID, err := uploadObjectID(file)
	if leaseErr := check(); leaseErr != nil {
		return http.StatusConflict, leaseErr
	}
	if err != nil || objectID != entry.objectID {
		cache.Complete(file.RealPath())
		return http.StatusNotFound, nil
	}

	err = mutateRevokingShares(d, file.Path, func() error {
		return d.user.Fs.RemoveAll(slashClean(r.URL.Path))
	})
	if err != nil {
		return errToStatus(err), err
	}

	cache.Complete(file.RealPath())
	d.recordEntry(r, audit.Entry{
		Action:  audit.ActionDelete,
		Path:    slashClean(r.URL.Path),
		Success: true,
	}, d.user)

	return http.StatusNoContent, nil
}

func withUploadLease(ctx context.Context, root string, cache UploadCache, fn func(uploadFence) (int, error)) (int, error) {
	status := http.StatusInternalServerError
	var handlerErr error
	err := cache.WithLease(ctx, root, func(check uploadFence) error {
		if err := check(); err != nil {
			return err
		}
		status, handlerErr = fn(check)
		return handlerErr
	})
	if errors.Is(err, errUploadLeaseHeld) {
		return http.StatusConflict, nil
	}
	if errors.Is(err, errUploadLeaseLost) {
		return http.StatusConflict, err
	}
	return status, err
}

func getUploadLength(r *http.Request) (int64, error) {
	uploadOffset, err := strconv.ParseInt(r.Header.Get("Upload-Length"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid upload length: %w", err)
	}
	return uploadOffset, nil
}

func getUploadOffset(r *http.Request) (int64, error) {
	uploadOffset, err := strconv.ParseInt(r.Header.Get("Upload-Offset"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid upload offset: %w", err)
	}
	return uploadOffset, nil
}
