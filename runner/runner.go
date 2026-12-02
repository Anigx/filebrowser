package runner

import (
	"github.com/filebrowser/filebrowser/v2/settings"
)

// Runner is a commands runner. Build-tagged files provide the execution
// behaviour: the standard build rejects configured hooks without compiling any
// process-execution code, while the exec_sandbox build runs them through the
// configured sandbox launcher.
type Runner struct {
	Enabled bool
	*settings.Settings
}
