//go:build !exec_sandbox

package runner

import (
	"fmt"

	"github.com/filebrowser/filebrowser/v2/execgate"
	"github.com/filebrowser/filebrowser/v2/users"
)

// RunHook refuses to run operations whose hook configuration would require
// process execution. The standard build deliberately contains no command
// runner, so it must reject the configuration instead of silently skipping it
// or failing later at a missing launcher.
func (r *Runner) RunHook(fn func() error, evt, _, _ string, _ *users.User) error {
	settings := r.Settings
	if settings != nil && configuredHooks(settings.Commands) {
		return fmt.Errorf("%w: event hooks are configured for %s", execgate.ErrUnavailable, evt)
	}
	return fn()
}

func configuredHooks(commands map[string][]string) bool {
	for _, entries := range commands {
		if len(entries) > 0 {
			return true
		}
	}
	return false
}
