//go:build exec_sandbox

package auth

import (
	"bytes"
	"fmt"
	"os"

	"github.com/filebrowser/filebrowser/v2/runner"
	"github.com/filebrowser/filebrowser/v2/settings"
)

// RunCommand starts the hook command and returns the action
func (a *HookAuth) RunCommand() (string, error) {
	name, args, err := runner.SplitCommandAndArgs(a.Command)
	if err != nil {
		return "", err
	}
	command := append([]string{name}, args...)

	s := a.Settings
	if s == nil {
		s = &settings.Settings{}
	}
	cmd, cancel, err := runner.NewCommand(s, command)
	if err != nil {
		return "", err
	}
	defer cancel()
	cmd.Env = append(os.Environ(), fmt.Sprintf("USERNAME=%s", a.Cred.Username))
	cmd.Env = append(cmd.Env, fmt.Sprintf("PASSWORD=%s", a.Cred.Password))

	var out bytes.Buffer
	cmd.Stdout = runner.LimitOutput(s, &out)
	if err := cmd.Run(); err != nil {
		return "", err
	}

	a.GetValues(out.String())

	return a.Fields.Values["hook.action"], nil
}
