package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
)

func TestResourceTextRejectsFileThatGrowsAfterStat(t *testing.T) {
	for _, tc := range []struct {
		name     string
		encoding string
	}{
		{name: "JSON"},
		{name: "X-Encoding", encoding: "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := []byte("resource-text-limit-test-key")
			perm := users.Permissions{Download: true, Modify: true}
			st := scopedUserStorage(t, t.TempDir(), perm, key)
			fSys := &growingTextFS{Fs: afero.NewMemMapFs()}
			const path = "/small.txt"
			if err := afero.WriteFile(fSys.Fs, path, []byte("small file"), 0o600); err != nil {
				t.Fatal(err)
			}
			injected := st.Users.(*customFSUser)
			injected.fs = fSys
			injected.followExternal = true

			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("X-Auth", signToken(t, st, perm, key))
			req.Header.Set("X-Encoding", tc.encoding)
			rec := httptest.NewRecorder()
			handle(resourceGetHandler, "", st, &settings.Server{}).ServeHTTP(rec, req)

			if rec.Code != http.StatusRequestEntityTooLarge || rec.Body.Len() > 1024 {
				t.Errorf("status = %d, body size = %d; want 413 with a short error body", rec.Code, rec.Body.Len())
			}
			if fSys.contentBytes != files.MaxTextBytes+1 {
				t.Errorf("read %d content bytes, want %d", fSys.contentBytes, files.MaxTextBytes+1)
			}
		})
	}
}

type growingTextFS struct {
	afero.Fs
	opens        int
	contentBytes int
}

func (f *growingTextFS) Open(name string) (afero.File, error) {
	return f.OpenFile(name, os.O_RDONLY, 0)
}

func (f *growingTextFS) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	f.opens++
	if f.opens == 2 {
		// The first open has already sniffed the header. Grow the file before
		// the content open so the earlier metadata still reports a small file.
		fd, err := f.Fs.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		err = fd.Truncate(files.MaxTextBytes + 4096)
		closeErr := fd.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	fd, err := f.Fs.OpenFile(name, flag, perm)
	if err != nil || f.opens == 1 {
		return fd, err
	}
	return countedTextFile{File: fd, bytesRead: &f.contentBytes}, nil
}

type countedTextFile struct {
	afero.File
	bytesRead *int
}

func (f countedTextFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	*f.bytesRead += n
	return n, err
}
