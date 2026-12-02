//go:build unix

package fbhttp

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
	"golang.org/x/sys/unix"
)

type fifoTestFS struct {
	afero.Fs
	t *testing.T
}

func (f fifoTestFS) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	return f.Fs.(afero.Lstater).LstatIfPossible(name)
}

func (f fifoTestFS) Open(name string) (afero.File, error) {
	return f.OpenFile(name, os.O_RDONLY, 0)
}

func (f fifoTestFS) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	info, err := f.Stat(name)
	if err != nil {
		return nil, err
	}
	// Report a regression immediately instead of blocking on the real FIFO.
	if info.Mode()&fs.ModeNamedPipe != 0 {
		f.t.Errorf("attempted to open FIFO at %q", name)
		return nil, fmt.Errorf("test filesystem refused to open FIFO at %q", name)
	}
	return f.Fs.OpenFile(name, flag, perm)
}

func TestRawArchiveSkipsFIFO(t *testing.T) {
	root := t.TempDir()
	const pipeName = "pipe"
	if err := unix.Mkfifo(filepath.Join(root, pipeName), 0o600); err != nil {
		t.Fatal(err)
	}
	const regularName, content = "regular.txt", "included in the archive"
	if err := os.WriteFile(filepath.Join(root, regularName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(pipeName, filepath.Join(root, "pipe-link")); err != nil {
		t.Fatal(err)
	}
	archiveFS := fifoTestFS{Fs: files.NewScopedFs(afero.NewOsFs(), root), t: t}
	d := &data{
		user:     &users.User{Fs: archiveFS},
		settings: &settings.Settings{},
		server:   &settings.Server{},
	}
	rec := httptest.NewRecorder()
	status, err := rawDirHandler(rec, httptest.NewRequest(http.MethodGet, "/?algo=zip", nil), d, &files.FileInfo{
		Fs:   archiveFS,
		Path: "/",
		Name: "test",
	})
	if status != 0 || err != nil {
		t.Fatalf("creating archive: status=%d, err=%v", status, err)
	}

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 || zr.File[0].Name != regularName {
		t.Fatalf("expected only %q in archive, got %v", regularName, zr.File)
	}
	got, err := fs.ReadFile(zr, regularName)
	if err != nil || string(got) != content {
		t.Fatalf("reading archived file: content=%q, err=%v", got, err)
	}
}

func TestDirectDownloadRejectsFIFO(t *testing.T) {
	for _, tc := range []struct {
		name        string
		handler     handleFunc
		publicShare bool
	}{
		{name: "public", handler: publicDlHandler, publicShare: true},
		{name: "authenticated", handler: rawHandler},
	} {
		for _, file := range []struct {
			name   string
			target string
			status int
		}{
			{name: "pipe.txt", status: http.StatusBadRequest},
			{name: "pipe-link.txt", target: "pipe.txt", status: http.StatusBadRequest},
			{name: "regular.txt", status: http.StatusOK},
			{name: "regular-link.txt", target: "regular.txt", status: http.StatusOK},
		} {
			t.Run(tc.name+"/"+file.name, func(t *testing.T) {
				root := t.TempDir()
				if err := unix.Mkfifo(filepath.Join(root, "pipe.txt"), 0o600); err != nil {
					t.Fatal(err)
				}
				const content = "regular file"
				if err := os.WriteFile(filepath.Join(root, "regular.txt"), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				if file.target != "" {
					if err := os.Symlink(file.target, filepath.Join(root, file.name)); err != nil {
						t.Fatal(err)
					}
				}

				key := []byte("direct-download-test-key")
				perm := users.Permissions{Share: true, Download: true}
				st := scopedUserStorage(t, root, perm, key)
				injected := st.Users.(*customFSUser)
				injected.fs = fifoTestFS{Fs: files.NewScopedFs(afero.NewOsFs(), root), t: t}
				injected.followExternal = true // Use the test filesystem as-is; it enforces scope itself.

				req := httptest.NewRequest(http.MethodGet, "/"+file.name, nil)
				if tc.publicShare {
					if err := st.Share.Save(&share.Link{Hash: "h", UserID: 1, Path: req.URL.Path}); err != nil {
						t.Fatal(err)
					}
					req.URL.Path = "h"
				} else {
					req.Header.Set("X-Auth", signToken(t, st, perm, key))
				}
				rec := httptest.NewRecorder()
				handle(tc.handler, "", st, &settings.Server{}).ServeHTTP(rec, req)
				if rec.Code != file.status {
					t.Fatalf("status = %d, want %d; body = %q", rec.Code, file.status, rec.Body.String())
				}
				if file.status == http.StatusOK && rec.Body.String() != content {
					t.Fatalf("body = %q, want %q", rec.Body.String(), content)
				}
			})
		}
	}
}
