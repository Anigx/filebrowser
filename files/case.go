package files

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/afero"
)

// CaseInsensitive reports whether the filesystem backing root treats file names
// case-insensitively, as NTFS, APFS, HFS+, exFAT and CIFS do. It creates a
// probe file and looks it up under a different case, mirroring how git detects
// core.ignoreCase.
//
// It probes rather than inferring from runtime.GOOS because neither direction
// holds: macOS can be formatted case-sensitively, and a Linux host commonly
// serves a case-insensitive mount. When the root cannot be written to, it falls
// back to the host's usual default rather than assuming case-sensitivity, since
// a read-only root is still exposed to the disclosure this guards against.
func CaseInsensitive(fs afero.Fs, root string) bool {
	probe, err := afero.TempFile(fs, root, "fb-case-probe-")
	if err != nil {
		return runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	}

	name := probe.Name()
	probe.Close()
	defer fs.Remove(name) //nolint:errcheck

	dir, base := filepath.Split(name)
	_, err = fs.Stat(filepath.Join(dir, strings.ToUpper(base)))
	return err == nil
}

// DirectoryCaseInsensitive reports whether directory lookups in dir ignore
// ASCII case. It uses read-only lookups, so it also works on a read-only
// mount. A directory that cannot be inspected conclusively is reported as
// case-sensitive.
//
// A path that does not exist yet is governed by the case mode of the deepest
// existing ancestor, because that is where its first missing component would
// be created.
func DirectoryCaseInsensitive(fs afero.Fs, dir string) bool {
	dir = filepath.Clean(dir)
	for {
		info, err := fs.Stat(dir)
		if err == nil {
			if !info.IsDir() {
				return false
			}
			return directoryCaseInsensitive(fs, dir)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// PathCaseInsensitive reports whether the directory that holds name's final
// component looks names up case-insensitively. For an existing directory that
// is the parent directory, not the directory itself: an empty directory is
// still looked up by name in its parent. A not-yet-created path uses the
// deepest existing ancestor.
func PathCaseInsensitive(fs afero.Fs, name string) bool {
	name = filepath.Clean(name)
	parent := filepath.Dir(name)
	if parent == name {
		// The root has no containing directory whose entries can be read.
		return DirectoryCaseInsensitive(fs, name)
	}
	return DirectoryCaseInsensitive(fs, parent)
}

// RulePathCaseInsensitive reports whether path names the same entries as
// rulePath under fs when compared case-insensitively. Only components that
// actually differ in case are checked, and each is checked in the directory
// that stores it. This keeps a case difference below a case-sensitive mount
// case-sensitive even when an ancestor directory folds case.
//
// The caller has already established that the paths match case-insensitively.
func RulePathCaseInsensitive(fs afero.Fs, rulePath, path string) bool {
	ruleParts := pathComponents(rulePath)
	pathParts := pathComponents(path)
	if len(ruleParts) > len(pathParts) {
		return false
	}

	differing := false
	for i, rulePart := range ruleParts {
		pathPart := pathParts[i]
		if pathPart == rulePart {
			continue
		}
		if !strings.EqualFold(pathPart, rulePart) {
			return false
		}
		differing = true

		parent := "/" + strings.Join(pathParts[:i], "/")
		if !DirectoryCaseInsensitive(fs, parent) {
			return false
		}
	}

	return differing
}

func pathComponents(name string) []string {
	name = filepath.ToSlash(name)
	name = strings.Trim(name, "/")
	if name == "" {
		return nil
	}
	return strings.Split(name, "/")
}

// directoryCaseInsensitive uses read-only lookups of an existing directory
// entry. There is no filesystem-type or OS default: the same filesystem type
// can support different case modes, even in different directories.
func directoryCaseInsensitive(fs afero.Fs, dir string) bool {
	f, err := fs.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()

	var alternate string
	for {
		names, readErr := f.Readdirnames(128)
		for _, name := range names {
			if alternate != "" {
				if name == alternate {
					return false
				}
				continue
			}
			alternate = flipASCIICase(name)
			if alternate == "" {
				continue
			}
			originalInfo, err := lstatIfPossible(fs, filepath.Join(dir, name))
			if err != nil {
				return false
			}
			alternateInfo, err := lstatIfPossible(fs, filepath.Join(dir, alternate))
			if err != nil || !os.SameFile(originalInfo, alternateInfo) {
				return false
			}
			// A second exact directory entry (e.g. a hard link) does
			// not prove case folding. Check before and after the probe
			// entry in the enumeration. Earlier batches had no cased
			// names, so they cannot contain the alternate spelling.
			for _, entry := range names {
				if entry == alternate {
					return false
				}
			}
		}
		if readErr != nil {
			return errors.Is(readErr, io.EOF) && alternate != ""
		}
	}
}

func flipASCIICase(name string) string {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' {
			return name[:i] + string(c^0x20) + name[i+1:]
		}
	}
	return ""
}
