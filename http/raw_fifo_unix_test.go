//go:build unix

package fbhttp

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
	"golang.org/x/sys/unix"
)

type archiveFIFOTestFS struct {
	afero.Fs
}

func (f archiveFIFOTestFS) Open(name string) (afero.File, error) {
	info, err := f.Stat(name)
	if err != nil {
		return nil, err
	}
	// Report a regression immediately instead of blocking on the real FIFO.
	if info.Mode()&fs.ModeNamedPipe != 0 {
		return nil, errors.New("archive tried to open a FIFO")
	}
	return f.Fs.Open(name)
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

	archiveFS := archiveFIFOTestFS{afero.NewBasePathFs(afero.NewOsFs(), root)}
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
