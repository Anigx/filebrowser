//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package fbhttp

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Redis expiry and a filesystem write cannot be atomic. Keep a second,
// non-expiring lock on the shared storage root until all filesystem work has
// stopped. Lock the directory itself so a resource mutation cannot unlink or
// replace a lock file. All replicas must mount the same root with shared locks.
func lockUploadRoot(root string) (func(), error) {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open upload storage root: %w", err)
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errUploadLeaseHeld
		}
		return nil, fmt.Errorf("lock upload storage root: %w", err)
	}
	return func() { _ = unix.Close(fd) }, nil
}
