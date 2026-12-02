//go:build unix

package files

import (
	"os"

	"github.com/spf13/afero"
	"golang.org/x/sys/unix"
)

func openForRead(fSys afero.Fs, name string) (afero.File, error) {
	// A FIFO substituted after Stat must not block Open before we can check
	// the opened descriptor. O_NONBLOCK does not change regular-file reads.
	return fSys.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
}
