package fbhttp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/users"
)

func mutateRevokingShares(d *data, path string, mutate func() error) error {
	return d.store.Share.WithPathMutation(func() error {
		if err := revokeResourceShares(d, path); err != nil {
			// A cleanup failure is a server error, regardless of the cause.
			return fmt.Errorf("revoke shares before mutating %q: %v", path, err)
		}
		return mutate()
	})
}

func revokeResourceShares(d *data, path string) error {
	fullPath, err := filepath.Abs(d.user.FullPath(slashClean(path)))
	if err != nil {
		return err
	}
	// Delete and rename act on the directory entry itself. Only its parent
	// is resolved: if the entry is a symlink, its target remains in place.
	parent, err := filepath.EvalSymlinks(filepath.Dir(fullPath))
	if err != nil {
		return err
	}
	source := filepath.Join(parent, filepath.Base(fullPath))
	owners := make(map[uint]*users.User)
	return d.store.Share.RevokeMatching(func(link *share.Link) (bool, error) {
		owner, found := owners[link.UserID]
		if !found {
			owner, err = d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, link.UserID)
			if err != nil && !errors.Is(err, fberrors.ErrNotExist) {
				return false, fmt.Errorf("load share owner %d: %w", link.UserID, err)
			}
			owners[link.UserID] = owner
		}
		if owner == nil {
			// Without an owner the public endpoint cannot serve the link.
			return false, nil
		}
		return sharePathTraverses(owner.FullPath(slashClean(link.Path)), source, d.server.CaseInsensitiveFs)
	})
}

// sharePathTraverses checks each directory entry used to resolve the share.
// Comparing only the final target would miss a link through the source that
// points back out of its subtree. Comparing entries also gives an exact path
// boundary: /source-other does not pass through /source.
func sharePathTraverses(path, source string, caseInsensitive bool) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	remaining := filepath.ToSlash(abs)
	volume := filepath.VolumeName(remaining)
	dir := filepath.FromSlash(volume + "/")
	remaining = remaining[len(volume):]

	for hops := 0; remaining != ""; {
		name, rest, _ := strings.Cut(strings.TrimLeft(remaining, "/"), "/")
		remaining = rest
		switch name {
		case "", ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}

		entry := filepath.Join(dir, name)
		if entry == source || caseInsensitive && strings.EqualFold(entry, source) {
			return true, nil
		}

		info, err := os.Lstat(entry)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if remaining != "" && !info.IsDir() {
				return false, nil
			}
			dir = entry
			continue
		}

		hops++
		if hops > 255 {
			return false, nil // Unresolvable symlink chain.
		}
		target, err := os.Readlink(entry)
		if err != nil {
			return false, err
		}
		target = filepath.ToSlash(target)
		if vol := filepath.VolumeName(target); vol != "" {
			dir = filepath.FromSlash(vol + "/")
			target = target[len(vol):]
		} else if strings.HasPrefix(target, "/") {
			dir = filepath.VolumeName(dir) + string(filepath.Separator)
		}
		// Keep dot-dot components from the link target until the preceding
		// component has been resolved, since it may itself be a symlink.
		remaining = target + "/" + remaining
	}
	return false, nil
}
