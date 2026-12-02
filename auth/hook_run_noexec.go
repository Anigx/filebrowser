//go:build !exec_sandbox

package auth

import "github.com/filebrowser/filebrowser/v2/execgate"

// RunCommand rejects authentication hooks because this build has no command
// runner. Login therefore fails closed with a build-level explanation.
func (a *HookAuth) RunCommand() (string, error) {
	return "", execgate.ErrUnavailable
}
