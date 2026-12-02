//go:build exec_sandbox

package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/gorilla/websocket"
)

func TestCommandEndpointRejectsLegacyShellMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX launcher fixture")
	}

	root := t.TempDir()
	launcher := filepath.Join(root, "launcher")
	// Record exactly what the endpoint would launch without executing the
	// target, even on a regression.
	if err := os.WriteFile(launcher, []byte("#!/bin/sh\nshift\nprintf '<%s>\\n' \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := []byte("command-regression-key")
	perm := users.Permissions{Execute: true}
	st := scopedUserStorage(t, root, perm, key)
	if err := st.Users.Update(&users.User{ID: 1, Commands: []string{"ls"}}, "Commands"); err != nil {
		t.Fatal(err)
	}
	set, err := st.Settings.Get()
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.Users.Get(root, false, uint(1))
	if err != nil {
		t.Fatal(err)
	}
	token := httptest.NewRecorder()
	if status, err := printToken(token, &data{store: st, settings: set}, user, time.Hour, ""); status != 0 || err != nil {
		t.Fatalf("issue token status=%d err=%v", status, err)
	}
	header := make(http.Header)
	header.Set("X-Auth", token.Body.String())
	set.ExecutionSandbox = settings.ExecutionSandbox{Enabled: true, Command: []string{launcher, "--"}}
	server := httptest.NewServer(handle(commandsHandler, "", st, &settings.Server{Root: root, EnableExec: true}))
	defer server.Close()
	url := "ws" + strings.TrimPrefix(server.URL, "http")

	for _, tc := range []struct {
		name  string
		shell []string
		raw   string
		want  string
	}{
		{name: "direct arguments", raw: `ls 'one; two' '$( )'`, want: "<ls>\n<one; two>\n<$( )>\n"},
		{name: "direct disallowed", raw: "ls; id", want: string(cmdNotAllowed)},
		{name: "shell plain", shell: []string{"sh", "-c"}, raw: "ls", want: "shell mode is no longer supported"},
		{name: "shell metacharacter", shell: []string{"sh", "-c"}, raw: "ls; id", want: "shell mode is no longer supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set.Shell = tc.shell
			if err := st.Settings.Save(set); err != nil {
				t.Fatal(err)
			}

			conn, res, err := websocket.DefaultDialer.Dial(url, header)
			if err != nil {
				if res != nil {
					t.Fatalf("upgrade response = %s: %v", res.Status, err)
				}
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(tc.raw)); err != nil {
				t.Fatal(err)
			}
			_, reply, err := conn.ReadMessage()
			if err != nil || !strings.HasPrefix(string(reply), tc.want) {
				t.Fatalf("command response = %q, %v; want %q", reply, err, tc.want)
			}
		})
	}
}
