package files

import (
	"fmt"
	"io"
	"os"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/spf13/afero"
)

const MaxTextBytes = 10 << 20 // 10 MiB

// ReadAllLimited reads at most limit+1 bytes and never returns partial content.
func ReadAllLimited(r io.Reader, limit int64) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fberrors.ErrFileTooLarge
	}
	return content, nil
}

// ReadText loads the entire regular file, subject to MaxTextBytes.
func (i *FileInfo) ReadText() ([]byte, error) {
	fd, err := OpenRegularFile(i.Fs, i.Path)
	if err != nil {
		return nil, err
	}
	defer fd.Close()
	return ReadAllLimited(fd, MaxTextBytes)
}

// OpenRegularFile follows allowed symlinks but refuses non-regular targets.
func OpenRegularFile(fSys afero.Fs, name string) (afero.File, error) {
	return openFileOfType(fSys, name, 0)
}

// OpenDirectory opens a directory for reading, checking its type like OpenRegularFile.
func OpenDirectory(fSys afero.Fs, name string) (afero.File, error) {
	return openFileOfType(fSys, name, os.ModeDir)
}

func openFileOfType(fSys afero.Fs, name string, mode os.FileMode) (afero.File, error) {
	info, err := fSys.Stat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode().Type() != mode {
		return nil, fmt.Errorf("refusing unexpected file type: %w", fberrors.ErrInvalidRequestParams)
	}

	fd, err := openForRead(fSys, name)
	if err != nil {
		return nil, err
	}
	info, err = fd.Stat()
	if err != nil {
		_ = fd.Close()
		return nil, err
	}
	if info.Mode().Type() != mode {
		_ = fd.Close()
		return nil, fmt.Errorf("refusing unexpected file type: %w", fberrors.ErrInvalidRequestParams)
	}
	return fd, nil
}
