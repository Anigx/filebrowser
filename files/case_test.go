package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/afero"
)

// caseModeFS stores every name in lower case and folds lookups in each
// directory that is not listed as sensitive. It models mounts with different
// case modes without a privileged mount, but it does not reproduce a real
// kernel's Unicode folding, short names, or alternate data streams.
type caseModeFS struct {
	afero.Fs
	sensitive map[string]bool
}

func newCaseModeFS(fs afero.Fs, sensitive ...string) *caseModeFS {
	dirs := make(map[string]bool, len(sensitive))
	for _, dir := range sensitive {
		dirs[caseModeKey(dir)] = true
	}
	return &caseModeFS{Fs: fs, sensitive: dirs}
}

func caseModeKey(name string) string {
	return strings.ToLower(filepath.ToSlash(filepath.Clean(name)))
}

func (f *caseModeFS) normalize(name string) string {
	clean := filepath.Clean(name)
	volume := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean[len(volume):], string(filepath.Separator))
	if rest == "" {
		return clean
	}

	parts := strings.Split(rest, string(filepath.Separator))
	dir := volume + string(filepath.Separator)
	for i, part := range parts {
		if !f.sensitive[caseModeKey(dir)] {
			part = strings.ToLower(part)
		}
		parts[i] = part
		dir = filepath.Join(dir, part)
	}
	return dir
}

func (f *caseModeFS) Open(name string) (afero.File, error) {
	return f.Fs.Open(f.normalize(name))
}

func (f *caseModeFS) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return f.Fs.OpenFile(f.normalize(name), flag, perm)
}

func (f *caseModeFS) Create(name string) (afero.File, error) {
	return f.Fs.Create(f.normalize(name))
}

func (f *caseModeFS) Mkdir(name string, perm os.FileMode) error {
	return f.Fs.Mkdir(f.normalize(name), perm)
}

func (f *caseModeFS) MkdirAll(name string, perm os.FileMode) error {
	return f.Fs.MkdirAll(f.normalize(name), perm)
}

func (f *caseModeFS) Remove(name string) error {
	return f.Fs.Remove(f.normalize(name))
}

func (f *caseModeFS) RemoveAll(name string) error {
	return f.Fs.RemoveAll(f.normalize(name))
}

func (f *caseModeFS) Rename(oldname, newname string) error {
	return f.Fs.Rename(f.normalize(oldname), f.normalize(newname))
}

func (f *caseModeFS) Stat(name string) (os.FileInfo, error) {
	return f.Fs.Stat(f.normalize(name))
}

func (f *caseModeFS) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	if lstat, ok := f.Fs.(afero.Lstater); ok {
		return lstat.LstatIfPossible(f.normalize(name))
	}
	info, err := f.Fs.Stat(f.normalize(name))
	return info, false, err
}

func (f *caseModeFS) Chmod(name string, mode os.FileMode) error {
	return f.Fs.Chmod(f.normalize(name), mode)
}

func (f *caseModeFS) Chown(name string, uid, gid int) error {
	return f.Fs.Chown(f.normalize(name), uid, gid)
}

func (f *caseModeFS) Chtimes(name string, atime, mtime time.Time) error {
	return f.Fs.Chtimes(f.normalize(name), atime, mtime)
}

// MemMapFs keys its entries by exact name, so it is case-sensitive.
func TestCaseInsensitiveReportsCaseSensitiveFs(t *testing.T) {
	fs := afero.NewMemMapFs()
	if err := fs.MkdirAll("/root", 0o755); err != nil {
		t.Fatal(err)
	}

	if CaseInsensitive(fs, "/root") {
		t.Error("CaseInsensitive() = true for a case-sensitive filesystem; want false")
	}
	assertNoProbeLeft(t, fs, "/root")
}

// Whatever the verdict, the probe file must not be left behind in the user's
// data directory.
func TestCaseInsensitiveRemovesProbe(t *testing.T) {
	root := t.TempDir()
	fs := afero.NewOsFs()

	t.Logf("CaseInsensitive(%s) = %v", root, CaseInsensitive(fs, root))
	assertNoProbeLeft(t, fs, root)
}

func assertNoProbeLeft(t *testing.T, fs afero.Fs, root string) {
	t.Helper()
	entries, err := afero.ReadDir(fs, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "fb-case-probe-") {
			t.Errorf("probe file left behind: %s", e.Name())
		}
	}
}

// Detection only reads directory entries, so a read-only case-insensitive
// mount is reported correctly instead of falling back to the host default.
func TestDirectoryCaseInsensitiveReadsReadOnlyMount(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "shared", "secret"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	mount := afero.NewReadOnlyFs(newCaseModeFS(afero.NewBasePathFs(afero.NewOsFs(), root)))
	if !DirectoryCaseInsensitive(mount, "/shared") {
		t.Error("DirectoryCaseInsensitive() = false for a read-only case-insensitive mount; want true")
	}
	if !PathCaseInsensitive(mount, "/shared/secret") {
		t.Error("PathCaseInsensitive() = false for a file on a read-only case-insensitive mount; want true")
	}
	if !PathCaseInsensitive(mount, "/shared/not-created-yet") {
		t.Error("PathCaseInsensitive() = false for a new path under a read-only case-insensitive mount; want true")
	}
}

func TestDirectoryCaseInsensitiveReportsCaseSensitiveDir(t *testing.T) {
	fs := afero.NewMemMapFs()
	if err := fs.MkdirAll("/Shared", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := afero.WriteFile(fs, "/Shared/secret", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if DirectoryCaseInsensitive(fs, "/Shared") {
		t.Error("DirectoryCaseInsensitive() = true for a case-sensitive directory; want false")
	}
}

// An existing directory is looked up by name in its parent. Its own entries,
// which may be empty, say nothing about whether its name has case aliases.
func TestPathCaseInsensitiveUsesParentOfExistingDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "shared", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	fs := newCaseModeFS(afero.NewBasePathFs(afero.NewOsFs(), root))
	if !PathCaseInsensitive(fs, "/shared/empty") {
		t.Error("PathCaseInsensitive() = false for an empty directory whose name folds in its parent; want true")
	}
}

// A path can cross mounts with different case modes. Only a component that
// differs in case decides the match, and it is checked in the directory that
// stores it, not in a mount deeper in the path.
func TestRulePathCaseInsensitiveChecksEachDifferingComponent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "shared", "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	upperRoot := newCaseModeFS(afero.NewBasePathFs(afero.NewOsFs(), root), "/shared")

	if !RulePathCaseInsensitive(upperRoot, "/Shared/secret.txt", "/shared/secret.txt") {
		t.Error("case difference above a case-sensitive mount was not folded")
	}
	if RulePathCaseInsensitive(upperRoot, "/shared/secret.txt", "/shared/SECRET.txt") {
		t.Error("case difference inside a case-sensitive mount was folded; the paths are distinct there")
	}

	otherRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(otherRoot, "Shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherRoot, "Shared", "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	lowerMount := newCaseModeFS(afero.NewBasePathFs(afero.NewOsFs(), otherRoot), "/")

	if !RulePathCaseInsensitive(lowerMount, "/Shared/Secret.txt", "/Shared/secret.txt") {
		t.Error("case difference inside a case-insensitive mount below a case-sensitive root was not folded")
	}
}
