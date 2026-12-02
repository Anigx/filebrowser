//go:build !exec_sandbox

package runner

import (
	"errors"
	"testing"

	"github.com/filebrowser/filebrowser/v2/execgate"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestStandardBuildHasNoCommandRunner(t *testing.T) {
	if execgate.Available {
		t.Fatal("execgate reports execution support without the exec_sandbox build tag")
	}
}

func TestStandardBuildRejectsConfiguredEventHooks(t *testing.T) {
	for _, event := range []string{"before_delete", "after_upload"} {
		t.Run(event, func(t *testing.T) {
			r := &Runner{Enabled: true, Settings: &settings.Settings{
				Commands: map[string][]string{event: {"/bin/echo", "must-not-run"}},
			}}
			ran := false
			err := r.RunHook(func() error {
				ran = true
				return nil
			}, event, "source", "destination", &users.User{})
			if !errors.Is(err, execgate.ErrUnavailable) {
				t.Fatalf("RunHook error = %v, want ErrUnavailable", err)
			}
			if ran {
				t.Fatal("operation ran although its hook configuration is unsupported in this build")
			}
		})
	}
}

func TestStandardBuildRunsOperationsWithoutHooks(t *testing.T) {
	r := &Runner{Enabled: true, Settings: &settings.Settings{}}
	ran := false
	if err := r.RunHook(func() error {
		ran = true
		return nil
	}, "delete", "source", "destination", &users.User{}); err != nil {
		t.Fatalf("RunHook without configured hooks returned error: %v", err)
	}
	if !ran {
		t.Fatal("operation did not run when no hooks are configured")
	}
}
