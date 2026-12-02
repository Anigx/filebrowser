//go:build !exec_sandbox

package auth

import (
	"errors"
	"testing"

	"github.com/filebrowser/filebrowser/v2/execgate"
)

func TestStandardBuildRejectsAuthHookCommand(t *testing.T) {
	a := &HookAuth{Command: "/bin/sh"}
	if _, err := a.RunCommand(); !errors.Is(err, execgate.ErrUnavailable) {
		t.Fatalf("RunCommand error = %v, want ErrUnavailable", err)
	}
}
