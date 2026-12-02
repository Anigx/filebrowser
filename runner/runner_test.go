//go:build exec_sandbox

package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
)

func TestEventHookPassesLiteralValuesThroughEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell fixtures")
	}

	dir := t.TempDir()
	t.Setenv("HOOK_PROCESS_LOG", filepath.Join(dir, "processes"))
	t.Setenv("HOOK_ARGV_LOG", filepath.Join(dir, "argv"))
	t.Setenv("HOOK_RECORDER", filepath.Join(dir, "recorder"))
	for name, script := range map[string]string{
		"launcher": "printf '%s\\n' launcher >> \"$HOOK_PROCESS_LOG\"\nshift\nexec \"$@\"\n",
		"hook":     "printf '%s\\n' hook >> \"$HOOK_PROCESS_LOG\"\nexec \"$HOOK_RECORDER\" \"$FILE\" \"$DESTINATION\" \"$USERNAME\" \"$SCOPE\" \"$TRIGGER\"\n",
		"recorder": "printf '%s\\n' recorder >> \"$HOOK_PROCESS_LOG\"\nprintf '%s\\000' \"$@\" > \"$HOOK_ARGV_LOG\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	const event = "rename"
	r := &Runner{Enabled: true, Settings: &settings.Settings{
		Commands: map[string][]string{"before_" + event: {`"` + filepath.Join(dir, "hook") + `"`}},
		ExecutionSandbox: settings.ExecutionSandbox{
			Enabled: true,
			Command: []string{filepath.Join(dir, "launcher"), "--"},
		},
	}}
	user := &users.User{Scope: dir, Username: "user; ` `", Fs: afero.NewBasePathFs(afero.NewOsFs(), dir)}
	for _, path := range []string{"$( ).txt", "name; name", "name` `.txt"} {
		const dst = "destination with spaces $( )"
		if err := r.RunHook(func() error { return nil }, event, path, dst, user); err != nil {
			t.Fatal(err)
		}
		log, err := os.ReadFile(filepath.Join(dir, "argv"))
		if err != nil {
			t.Fatal(err)
		}
		want := []string{user.FullPath(path), user.FullPath(dst), user.Username, user.Scope, "before_" + event, ""}
		if got := strings.Split(string(log), "\x00"); !slices.Equal(got, want) {
			t.Errorf("hook argv = %q, want %q", got, want)
		}
	}
	processes, err := os.ReadFile(filepath.Join(dir, "processes"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Repeat("launcher\nhook\nrecorder\n", 3); string(processes) != want {
		t.Errorf("hook process log = %q, want %q", processes, want)
	}
}

func TestEventHookRejectsLegacyInterpolation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		shell []string
		want  string
	}{
		{name: "shell wrapper", raw: `report "$FILE"`, shell: []string{"sh", "-c"}, want: "shell mode is no longer supported"},
		{name: "argv interpolation", raw: `report "${FILE}"`, want: "variable expansion in hook arguments is no longer supported"},
		{name: "inherited variable", raw: `report "${HOME}"`, want: "variable expansion in hook arguments is no longer supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{Enabled: true, Settings: &settings.Settings{
				Shell:    tc.shell,
				Commands: map[string][]string{"before_rename": {tc.raw}},
			}}
			user := &users.User{Fs: afero.NewBasePathFs(afero.NewOsFs(), t.TempDir())}
			err := r.RunHook(func() error {
				t.Fatal("operation ran after an invalid before hook")
				return nil
			}, "rename", "source", "target", user)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("hook error = %v, want %q", err, tc.want)
			}
		})
	}
}
