//go:build !exec_sandbox

package fbhttp

import "net/http"

const commandExecutionUnavailable = "command execution is not available in this build; rebuild with -tags exec_sandbox"

// commandsHandler rejects the endpoint before a WebSocket upgrade. The standard
// build has no command runner, so this is a build-level refusal rather than a
// runtime sandbox or launcher failure.
var commandsHandler = withUser(func(w http.ResponseWriter, _ *http.Request, _ *data) (int, error) {
	http.Error(w, commandExecutionUnavailable, http.StatusForbidden)
	return 0, nil
})
