# Command execution and hooks

> [!CAUTION]
>
> Command execution converts File Browser into an execution broker. It is not a
> normal file-management feature and must remain disabled unless there is a
> separately reviewed operational requirement.

## Build-time gate

This fork decides whether execution exists when the binary is built, not when a
request arrives:

- The **standard build** (no build tags) contains no command runner, no event
  hook runner, and no authentication hook runner. The process-execution
  implementation and its `os/exec` boundary are not compiled into this binary.
- The **exec sandbox build** uses `-tags exec_sandbox` and contains the previous
  execution implementation, including the `executionSandbox` contract described
  below.

The supplied Docker image and the normal `go build ./...` / `task build` output
are standard builds. Enabling execution there does not expose a partially
working feature; it is rejected at the configuration, endpoint, or startup
boundary with a message that the build lacks execution support.

### What the standard build rejects

Without the tag, the following surfaces are not available:

- **Interactive commands.** `GET /api/command` returns HTTP 403 before any
  WebSocket upgrade. The response names the missing build tag instead of
  attempting to start a process.
- **Event hooks.** If the persisted settings contain a `before_*` or `after_*`
  hook command, operations that would trigger the hook fail with a build-level
  error. The operation is not silently performed while its configured hook is
  skipped.
- **Authentication hooks.** A hook-auth login fails with HTTP 403 and the
  build-level error. Credentials are not passed to any process.
- **Execution settings.** Adding a new hook command through
  `filebrowser cmds add` or the settings API fails with a build-level error.
  Saving an enabled `executionSandbox` or `enableExec=true` also fails. Starting
  the server while the stored server settings request execution fails and asks
  the operator either to rebuild with `-tags exec_sandbox` or to disable
  execution explicitly. Existing hook commands stay removable so an inherited
  configuration can be cleaned up.
- **User interface.** The command runner UI remains hidden because the server
  settings exposed to the frontend never advertise execution in this build.

These refusals exist so a configuration mistake cannot turn into an unexpected
host process. They do not replace the operational contract for a tagged build.

## Exec sandbox build

To include execution, build the binary explicitly:

```sh
go build -tags exec_sandbox ./...
```

A custom Docker image must add the same `-tags exec_sandbox` argument to its
`go build` step. Do not modify the standard image or Compose profile in place.
Treat such an image as privileged infrastructure and assess it separately.

All execution paths in the tagged build — interactive commands, event hooks, and
authentication hooks — call the same `runner.NewCommand` boundary. It refuses
every command unless a valid `executionSandbox` setting is enabled. There is no
raw `os/exec` fallback.

The external launcher configured through `executionSandbox.command` must:

1. be an absolute executable path and end in `--`; File Browser appends the
   requested executable and its arguments after that delimiter;
2. run the target as an unprivileged UID/GID;
3. disable networking by default;
4. expose only explicit read-only inputs and a minimal writable working area;
5. enforce process-count, wall-clock, CPU, memory, and output limits; and
6. deny capability escalation, device access, host mounts, and setuid paths.

The launcher has to work with the actual container security profile. Namespace
launchers often need kernel/Docker permissions that conflict with
`no-new-privileges`, dropped capabilities, or Docker's seccomp policy. Do not
weaken those controls merely to make a launcher start. If the launcher cannot be
proven to isolate the command in the target environment, keep execution
disabled.

The server-side boundary also sets a default 30-second deadline and 1 MiB output
limit. Those are defense in depth, **not** a substitute for OS-level isolation.

The launcher is the only component that can enforce scope isolation and prevent
an allowed program from starting another program. File Browser cannot guarantee
either property from inside the application process. An operator who enables the
tagged build accepts responsibility for both:

- running the target with no access outside the intended user scope, including
  the File Browser database, other users' files, and the host; and
- preventing allowed programs from spawning further programs, for example with a
  process limit, a seccomp profile, or a launcher policy that rejects known
  escape-capable programs.

## Hooks and command UI in the tagged build

With a separately reviewed sandbox deployment, File Browser supports event hooks
for copy, rename, upload, delete, and save. The interactive command UI remains
limited to commands granted to the user. These controls decide *which* command
may be requested; the external launcher decides whether it can safely execute.

### Migrate legacy shell settings and event hooks

The global `shell` wrapper is no longer supported for interactive commands or
event hooks. A non-empty shell executable in that setting causes a configuration
error. Clear it with `filebrowser config set --shell=""` against the instance
database, or set `shell` to an empty array in the settings API.

Interactive input is split into an executable and literal arguments. The
executable must match an allowlist entry exactly; shell operators, substitutions,
and redirects are not evaluated. Grant only programs whose user-controlled
arguments cannot invoke other programs or interpret code.

Configure event hooks as fixed executables or script files, with optional static
arguments. Old `$FILE` or `${FILE}`-style substitutions in configured arguments
are rejected, even when no global shell was configured. Move those references
into the script file. File Browser sets `FILE` (the full file path),
`DESTINATION` (the full destination path for copy and rename), `SCOPE`,
`TRIGGER`, and `USERNAME` in its environment. Share hashes are not passed to
event hooks. For example, configure `/opt/hooks/report-change` as the hook and
put the following in that executable file:

```sh
#!/bin/sh
exec /opt/bin/report-change -- "$FILE" "$DESTINATION" "$USERNAME"
```

Keep the script static and quote the values as arguments. Do not feed them
through `eval` or use them to construct other shell source.

Authentication hooks are especially sensitive because they process credentials.
The hook command receives `USERNAME` and `PASSWORD` via its environment. Treat
that launcher and hook implementation as authentication infrastructure: prevent
logging, network exfiltration, shell parsing of untrusted inputs, and inherited
secrets. Prefer a supported external identity provider over auth hooks.

## Verification gate

The standard build must prove that execution is absent, and the tagged build must
still compile and pass its execution tests:

```sh
go test ./...
go vet ./...
go build -tags exec_sandbox ./...
go test -tags exec_sandbox ./runner/... ./auth/... ./http/... ./settings/...
```

Before enabling execution for users, also verify in an isolated test deployment
with the tagged build:

```sh
# Run a deliberately harmless command through the real launcher and prove:
# - no network route exists;
# - the process has the intended UID/GID;
# - forbidden files/devices are unavailable;
# - timeout, process, and output limits terminate it;
# - malformed launcher settings fail closed.
```

Record the image digest, launcher version/configuration, kernel/Docker version,
and the result. Re-run this gate whenever any of them changes.

For the fork-wide advisory mapping and residual risks, see
[`security-status.md`](security-status.md).
