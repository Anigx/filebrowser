//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

package fbhttp

import "errors"

func lockUploadRoot(string) (func(), error) {
	return nil, errors.New("shared upload storage locks are not supported on this platform")
}
