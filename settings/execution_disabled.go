//go:build !exec_sandbox

package settings

import (
	"fmt"

	"github.com/filebrowser/filebrowser/v2/execgate"
)

// validateExecutionSettings refuses an enabled execution sandbox in a build
// that has no command runner. Existing hook commands are left readable and
// removable; the execution boundaries reject them when they would run.
func validateExecutionSettings(set *Settings) error {
	if set.ExecutionSandbox.Enabled {
		return fmt.Errorf("%w: the execution sandbox cannot be enabled", execgate.ErrUnavailable)
	}
	return nil
}

func validateExecutionServer(ser *Server) error {
	if ser.EnableExec {
		return fmt.Errorf("%w: --disable-exec=false is not supported", execgate.ErrUnavailable)
	}
	return nil
}
