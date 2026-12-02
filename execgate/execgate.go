// Package execgate records whether command and hook execution is compiled into
// this binary. The decision is made by the build tag, not by runtime settings.
package execgate

import "errors"

// ErrUnavailable is returned by every execution boundary in a build that was
// compiled without the exec_sandbox tag.
var ErrUnavailable = errors.New("command and hook execution is not compiled into this build; rebuild with -tags exec_sandbox")
