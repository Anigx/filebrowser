> [!NOTE]
> **[Anigx](https://github.com/Anigx) continues to develop and maintain this fork of File Browser.**
> The [original upstream project](https://github.com/filebrowser/filebrowser) was archived
> on September 1, 2026. That archive notice applies to upstream, not to this fork.

<p align="center">
  <img src="./branding/banner.png" width="550"/>
</p>

File Browser provides a file managing interface within a specified directory and it can be used to upload, delete, preview and edit your files. It is a **create-your-own-cloud**-kind of software where you can just install it on your server, direct it to a path and access your files through a nice web interface.

**Upstream background:** [Goodbye File Browser, for Real This Time](https://hacdias.com/2026/07/28/filebrowser/), July 2026.

## Security

This fork addresses a documented subset of the 62 published upstream advisories.
Each row of the [advisory matrix](docs/security-status.md#advisory-to-fix-to-test-matrix)
identifies the regression evidence for that advisory, and the listed tests must
pass before a release. This fork does **not** claim to fix every known upstream
vulnerability.

[Remaining risks](docs/security-status.md#residual-risk-and-review-boundary)
include shared rate-limit and challenge budgets behind a reverse proxy or NAT,
the ability to sign in to a key-enrolled account with a leaked fallback
password, and the upgrade boundary that old non-discoverable security keys no
longer work for usernameless sign-in and must be replaced through the documented
recovery path.

Published upstream advisories remain available from
[GitHub Security Advisories](https://github.com/filebrowser/filebrowser/security/advisories).
Report vulnerabilities affecting this fork privately as described in
[`SECURITY.md`](SECURITY.md); do not report them to the archived upstream project.

For deployment:

- **Do not expose File Browser directly to the internet.** Use a separate TLS
  proxy with its own authentication and configure trusted proxy IPs explicitly.
- **Do not execute commands or hooks unless you build for it deliberately.**
  The standard build and the supplied hardened image contain no command, event
  hook, or authentication hook runner; the related endpoints and settings are
  rejected at the build boundary. Execution exists only in an explicit
  `-tags exec_sandbox` build, which delegates scope and process isolation to a
  separately reviewed external launcher. See
  [`docs/command-execution.md`](docs/command-execution.md).
- **Run it unprivileged in the supplied hardened Compose profile**, mounting only
  the directory intended for service. See [`docs/deployment.md`](docs/deployment.md).
- **Record the source commit, immutable image ID, architecture, and exact unit,
  browser, and restore tests run for each release.** For GHCR packages, record
  the version tag and index digest for release provenance and rollback.
  `latest` is a mutable alias for the most recently published stable index;
  automatic updates remain an operator decision.

## Documentation

The fork supports [FIDO2 security-key-first sign-in with password fallback](docs/authentication.md#security-key-first-login-with-password-fallback),
including compatible YubiKeys. It is opt-in and uses the built-in JSON auth mode.

Documentation on how to install, configure, and build this project lives in [`docs`](docs) in this repository.

[CONTRIBUTING.md](CONTRIBUTING.md) documents how to build and develop the project, which remains useful to anyone forking it.

## License

[Apache License 2.0](LICENSE) © File Browser Contributors
