//go:build !unix

package files

import "github.com/spf13/afero"

func openForRead(fSys afero.Fs, name string) (afero.File, error) {
	return fSys.Open(name)
}
