//go:build exec_sandbox

package runner

import (
	"errors"

	"github.com/filebrowser/filebrowser/v2/settings"
)

// ParseCommand parses a command into its executable and arguments without
// passing any part of it to a shell. Legacy shell settings fail closed.
func ParseCommand(s *settings.Settings, raw string) ([]string, error) {
	if len(s.Shell) > 0 && s.Shell[0] != "" {
		return nil, errors.New("shell mode is no longer supported; clear the shell setting and use a direct command or a script file")
	}

	name, args, err := SplitCommandAndArgs(raw)
	if err != nil {
		return nil, err
	}

	return append([]string{name}, args...), nil
}
