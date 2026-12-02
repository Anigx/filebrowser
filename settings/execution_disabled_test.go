//go:build !exec_sandbox

package settings

import (
	"errors"
	"testing"

	"github.com/filebrowser/filebrowser/v2/execgate"
)

func TestStandardBuildRejectsExecutionSettings(t *testing.T) {
	if err := (ExecutionSandbox{Enabled: true}).Validate(); !errors.Is(err, execgate.ErrUnavailable) {
		t.Fatalf("enabled sandbox validation error = %v, want ErrUnavailable", err)
	}

	if err := validateExecutionSettings(&Settings{
		ExecutionSandbox: ExecutionSandbox{Enabled: true},
	}); !errors.Is(err, execgate.ErrUnavailable) {
		t.Fatalf("execution settings validation error = %v, want ErrUnavailable", err)
	}

	if err := validateExecutionServer(&Server{EnableExec: true}); !errors.Is(err, execgate.ErrUnavailable) {
		t.Fatalf("server execution validation error = %v, want ErrUnavailable", err)
	}
}
