# Security status of this fork

This document tracks security work in `Anigx/filebrowser`. It applies to the
current `master` branch only. The upstream project is archived and does not ship
security fixes; this fork is not a claim that every historical File Browser
advisory has been remediated.

## Supported deployment baseline

Use the source-built Docker/Compose deployment in [`deployment.md`](deployment.md):
loopback-only HTTP, unprivileged UID 1000, read-only container root filesystem,
dropped capabilities, `no-new-privileges`, bounded process/memory limits, and a
separate TLS/authentication proxy if remote access is needed. The command runner,
hooks, external symlink following, self-signup, and proxy authentication should
remain disabled unless their documented preconditions are met.

## Advisory-to-fix-to-test matrix

The rows below are the published upstream advisories addressed by the fork.
The regression evidence identifies the behavior exercised by tests; those tests
must pass before a release. Advisory
severity and wording are owned by the upstream GitHub advisory records.

| Advisory | Fork mitigation | Regression evidence |
| --- | --- | --- |
| [GHSA-3v48-283x-f2w4](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-3v48-283x-f2w4) | Password-protected shares no longer accept or return legacy URL tokens. Download and preview tickets expire after 60 seconds or after first use; each is bound to the share, path, and download parameters. Browser range retries require a separate HttpOnly cookie. Legacy direct URLs must be replaced with share-page links. | `TestPublicShareHandlerAuthentication`, `TestPublicShareDownloadTicketOneUseAndExpiry`, `TestPublicShareDownloadTicketBinding`, and `TestPublicSharePasswordDownloadAndPreview` |
| [GHSA-c4fr-5f24-4wrj](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-c4fr-5f24-4wrj) | Rejects directory uploads and never recursively cleans up a failed file write. | `TestResourcePostDirectoryDoesNotBypassDeletePermission` in `http/security_regression_test.go` |
| [GHSA-7w29-q235-57m9](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-7w29-q235-57m9) | Evaluates rules for both an authenticated in-scope symlink alias and its resolved target. For targets that do not exist yet, the deepest existing ancestor is resolved and the remaining components are appended lexically, so uploads, directories, and other creation targets below an alias are checked against the target tree before anything is written. Public directory shares rooted at an in-scope symlink use the resolved directory and retain rules for both the alias and the target tree. | `TestRuleDeniesInScopeSymlinkAliasToProtectedTarget` in `http/rules_path_test.go`; `TestRulesCoverCreationUnderInScopeSymlinkAlias` and `TestRulesDenyUncreatedPathResolvedBelowAlias` in `http/rules_creation_test.go`; `TestPublicSymlinkShareKeepsOwnerRules` in `http/public_symlink_test.go` |
| [GHSA-77x8-73f4-5485](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-77x8-73f4-5485) | Checks rules for the tree that a recursive copy follows through its source root, including the corresponding destination paths, before copying. The destination is checked through its deepest existing ancestor when it does not exist yet, so a copy cannot land below a denied alias. The rename-to-copy fallback uses the same check. | `TestCopyTreeRulesCoverSymlinkRoot` in `http/rules_path_test.go`; `TestRulesCoverCreationUnderInScopeSymlinkAlias` in `http/rules_creation_test.go` |
| [GHSA-fgm5-pw99-w2p7](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-fgm5-pw99-w2p7) | Canonicalizes host path separators before every rule decision. Non-regex path rules are matched case-insensitively only for the components whose filesystem lookups actually fold case, using read-only directory probes on the concrete path instead of one startup flag for the server root. Case-sensitive paths stay exact, and read-only case-insensitive mounts are still detected. Regular-expression rules are unchanged; use `(?i)` to fold them. | `TestRuleCaseVariantFollowsPathFilesystem` in `http/rules_case_test.go`; `TestDirectoryCaseInsensitiveReadsReadOnlyMount` and `TestRulePathCaseInsensitiveChecksEachDifferingComponent` in `files/case_test.go` |
| [GHSA-39cx-23x9-5c8p](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-39cx-23x9-5c8p) | Requires server-side execution to be enabled and the user to have execute permission before WebSocket upgrade; bounds command input. | `TestCommandEndpointRejectsBeforeWebSocketUpgrade` in `http/security_regression_test.go` checks rejection with both execution gates disabled. The input bound is not covered by this test. |
| [GHSA-jvpw-637p-h3pw](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-jvpw-637p-h3pw) | Event hook values are supplied exclusively through the environment. The runner rejects the legacy shell wrapper and variable interpolation into configured arguments. | `TestEventHookPassesLiteralValuesThroughEnvironment` and `TestEventHookRejectsLegacyInterpolation` in `runner/runner_test.go` |
| [GHSA-8c9q-7855-wfxq](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-8c9q-7855-wfxq) | The command endpoint rejects legacy shell mode and checks the exact target executable against the user's allowlist before launching it with separate arguments. | `TestCommandEndpointRejectsLegacyShellMode` in `http/commands_test.go` |
| [GHSA-hc8f-m8g5-8362](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-hc8f-m8g5-8362) | Command execution is not compiled into the standard build. The command endpoint, event hooks, authentication hooks, and execution settings are rejected at the build boundary instead of attempting to run without isolation. The `exec_sandbox` build retains the external-launcher contract and makes the operator responsible for confining the target to the intended scope, including the database and other users' files. | `TestStandardBuildRejectsCommandEndpointBeforeUpgrade`, `TestStandardBuildRejectsConfiguredEventHooks`, `TestStandardBuildRejectsAuthHookCommand`, and `TestStandardBuildRejectsExecutionSettings` in the standard build; `TestNewCommandSandboxWrapsTargetWithoutRawFallback` and `TestNewCommandSandboxFailsClosedWithoutLauncher` in the `exec_sandbox` build |
| [GHSA-3q2w-42mv-cph4](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-3q2w-42mv-cph4) | An allowed program can still spawn other programs; File Browser cannot enforce a process boundary from inside the application. The standard build removes execution entirely. The `exec_sandbox` build requires the external launcher to enforce process limits and deny escape-capable programs, so the executable allowlist is not treated as a security boundary. | The standard-build rejection tests above; the tagged build's launcher verification gate in [`command-execution.md`](command-execution.md#verification-gate) |
| [GHSA-448h-jr2h-3vhp](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-448h-jr2h-3vhp) | Limits subtitle/text conversion reads and checks for regular files before and after opening a source. | `TestSubtitleFileHandlerRejectsOversizedSource` and `TestSubtitleFileHandlerRejectsObjectReplacedAfterStat` in `http/security_regression_test.go` check the subtitle size limit and rejection of a source replaced by a directory before the handler opens it. |
| [GHSA-8q5j-8wcr-8v2v](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-8q5j-8wcr-8v2v) | Public and authenticated direct downloads reject non-regular files and symlinks to them before opening; archives omit these entries. | `TestRawArchiveSkipsFIFO` and `TestDirectDownloadRejectsFIFO` in `http/raw_fifo_unix_test.go` use real FIFOs and verify both direct paths, symlink handling, and regular-file downloads. |
| [GHSA-7xqm-7738-642x](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-7xqm-7738-642x) | JSON and `X-Encoding` text reads share a 10 MiB limit on actual bytes read, plus one byte to detect overflow. If a file grows past the limit after the metadata check, the request returns HTTP 413 without serving the text. | `TestResourceTextRejectsFileThatGrowsAfterStat` in `http/resource_read_limit_test.go` checks both response paths and counts bytes read. |
| [GHSA-r6pg-pg54-rcr5](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-r6pg-pg54-rcr5) | Revokes public shares across users at or below the affected path before resource or TUS deletion. If revocation fails, the server logs the error, returns HTTP 500 and skips the filesystem deletion. | `TestResourceMutationsRevokeShares` and `TestResourceMutationsAbortOnShareRevocationError` (`delete`, `tus-delete`); `TestResourceShareRevocationThroughSymlinks`; `TestShareCreationRechecksPathAfterResourceDeletion` in `http/share_test.go` |
| [GHSA-m8v4-4w34-rrvf](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-m8v4-4w34-rrvf) | Revokes public shares across users at or below the original path before renaming, including files created via TUS. If revocation fails, the server logs the error, returns HTTP 500 and skips the filesystem move. | `TestResourceMutationsRevokeShares` and `TestResourceMutationsAbortOnShareRevocationError` (`rename`, `rename-tus-upload`) in `http/share_test.go` |
| [GHSA-4r8p-gqj2-mwgm](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-4r8p-gqj2-mwgm) | Serializes upload lifecycle mutations per instance and, when `--redisCacheUrl` is configured, across replicas. A Redis lease with a random token is re-checked before every write of a TUS PATCH, and a non-expiring advisory lock on the shared storage root keeps a successor out until a request that lost its lease has stopped. A lost lease aborts with HTTP 409 and rolls back the unacknowledged prefix; object identity is validated and chunk progression is capped at the declared length. | `TestTusPatchEnforcesUploadLength`, `TestTusUnknownLengthChunkRollbackAndBoundary`, `TestTusLifecycleMutationsCannotRebindReplacement`, `TestTusPatchStopsWhenLeaseIsStolen`, `TestTusPatchRejectsLeaseLostBeforeWrite`, and the `TestRedisUploadLease*` tests |
| [GHSA-v7vv-5wj2-gfcj](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-v7vv-5wj2-gfcj) | Persists per-token JTI sessions, validates them on each request, supports single-token logout, atomic renewal rotation, and user session epochs. | `TestJWTSessionLogoutAndRenewalRotation` and `TestSessionsPersistAndRotateAtomically` |
| [GHSA-xqp3-jq6g-x3qm](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-xqp3-jq6g-x3qm) | Accepts proxy-auth identity headers only from explicitly configured peer IP/CIDR ranges. | `TestProxySessionExpiryAndReauthentication` in `http/auth_test.go` checks login from trusted and untrusted peers with the identity header. |
| [GHSA-6759-996p-gpj6](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-6759-996p-gpj6) | Self-registration requires `createUserDir` and derives the scope from the user directory independently of `defaults.scope`. Admin and execution rights remain off. | `TestSignupScopeContainment` and `TestSignupRejectsCollidingNormalizedScope` in `http/auth_test.go` |
| [GHSA-cm2r-rg7r-p7gg](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-cm2r-rg7r-p7gg) | Limits password login attempts per direct peer IP and normalized username, including unknown names, with HTTP 429 and `Retry-After` even without WebAuthn or CAPTCHA. A successful password login resets the account budget. | `TestPasswordLoginBudget` and `TestPasswordLoginBudgetNameTableCapacity` in `http/login_attempts_test.go` |

## Command and hook execution

Command execution, event hooks, and authentication hooks are a compile-time
feature. The standard build (no build tags) does not contain the command runner
at all: `/api/command` rejects the request with HTTP 403, persisted hook
configuration makes the affected operation fail with a build-level error, hook
login is denied, and attempts to save execution settings are rejected. The
supplied runtime image is a standard build, so this is a structural property,
not a missing environment variable or an absent launcher.

An operator who has a real need for execution must build and independently
assess a dedicated image with `-tags exec_sandbox` and configure
`executionSandbox` as a persisted application setting. The launcher must be an
absolute command ending in `--`; File Browser appends the requested command only
after that delimiter. The launcher must enforce all of the following itself:
unprivileged identity, no network by default, minimal read-only mounts, an
explicit writable work area, process and time limits, and no capability
escalation. It is also the only component that can keep a command inside the
intended user scope and stop an allowed program from spawning another program.
The application cannot provide either guarantee while it delegates isolation to
an external launcher. The hardened Compose profile also needs to be reviewed with
that launcher: many namespace-based launchers are incompatible with
`no-new-privileges`, dropped capabilities, or a restrictive Docker seccomp
profile.

There is deliberately no `EXECUTION_SANDBOX_*` Compose environment variable:
settings are persisted application state, and an environment variable that
appeared to enable a sandbox without updating those settings would be unsafe and
misleading.

## Residual risk and review boundary

- The upstream advisory catalog lists 62 published advisories. This count
  describes the upstream catalog; it does not measure open vulnerabilities in
  this fork. The matrix documents the fork's targeted fixes.
- `uploadObjectID` requires filesystem `Dev` and `Ino`. Filesystems that do not
  expose a stable identity fail TUS safely rather than falling back to a
  path-only cache. Test an intended NFS, SMB, OverlayFS, or non-Linux deployment
  before enabling resumable uploads.
- Cross-replica TUS fencing with `--redisCacheUrl` requires every replica to
  mount the same storage root and that filesystem to provide advisory `flock`
  locks shared between hosts (a local filesystem, or NFS with working `lockd`).
  A replica that cannot lock the root fails the upload mutation instead of
  writing without serialization. Non-Unix builds reject Redis-backed upload
  leases for the same reason; single-instance deployments keep using the
  in-process lock.
- For non-existent filesystem paths, rule evaluation resolves the deepest
  existing ancestor (following in-scope symlinks) and appends the remaining
  components lexically. For those remaining components, the case mode of the
  existing parent decides case folding, because on a case-insensitive parent two
  spellings would create the same name. Creation remains subject to the normal
  scope, permission, and parent-path checks. A target whose deepest existing
  ancestor resolves outside the user's root cannot be represented in the user's
  rule namespace; access to it is governed by the `FollowExternalSymlinks`
  setting.
- Share revocation compares each link in its owner's current scope. It includes
  paths that traverse symlinks to or through the affected entry. Removing a
  symlink itself leaves direct shares of its still-existing target intact.
  Directory shares rooted above the affected entry retain their existing
  behavior. The revocations and the filesystem mutation do not form a single
  transaction: links already revoked stay revoked if another revocation or the
  subsequent file operation fails. The application serializes share creation
  and scope updates made through the users API with revocation and the
  built-in file mutation. This does not account for out-of-band filesystem or
  account changes, separate paths to the same inode (for example hard links),
  or public requests already using a share when it is revoked.
- `POST /api/webauthn/login/method` consistently returns
  `200 {"method":"securityKey"}` for valid requests within the rate limits.
  The response describes the instance regardless of the username. The
  endpoint does not access account data, verify CAPTCHA, or create a
  challenge. The login page no longer calls it.
- `POST /api/webauthn/login/start` no longer performs an account lookup. For a
  valid request within the rate limits and after the optional CAPTCHA check it
  returns `200` with a discoverable-login challenge and no `allowCredentials`,
  regardless of whether the username is unknown, has no keys, has keys, or is
  omitted. The response carries no account, epoch, or key information. The
  former enrollment oracle through this endpoint is therefore closed.
- The new boundary is the credential type: key sign-in requires a discoverable
  (resident) credential registered with this release. Credentials registered by
  older releases cannot be used for usernameless sign-in: they were not
  registered as resident credentials, so the authenticator does not return
  their user handle and the server's handle comparison fails. Whether an
  authenticator actually created a discoverable credential cannot be verified
  server-side; the server only requires it in the registration options and
  matches the stored handle at sign-in. Key-only accounts that relied on such a
  credential must be recovered offline with
  `users recover-password` (or by an administrator reset), then sign in with a
  password and register a new key. See
  [Recovery for key-only accounts](authentication.md#recovery-for-key-only-accounts).
- WebAuthn user handles are 32 random bytes from `crypto/rand`, generated per
  account and stored in its security state. They are not derived from the
  account ID and cannot be predicted for another account. `login/finish`
  resolves the account by scanning all stored security states for the exact
  handle; the scan does not stop at a match, so the order of accounts does not
  leak through timing. The extra signature work for a known account therefore
  does not allow enumeration of accounts with keys, because an attacker cannot
  guess a valid handle. An unauthenticated caller can still estimate the total
  number of stored security states from the scan cost. A missing handle never
  matches. A stored handle that equals the deterministic value an earlier
  release derived from its own account ID also never matches: the lookup
  recognizes that value only to skip the state and never resolves an account
  from a derived handle. The next write to such an account (registration or an
  epoch-changing change) replaces that stored handle with a fresh random one.
  Credentials registered while the deterministic handle was stored cannot be
  used for usernameless sign-in; affected users register a new key via the
  documented [recovery for key-only accounts](authentication.md#recovery-for-key-only-accounts).
  All of these cases return the same `403` response.
- Server-side enforcement of discoverability is not possible: a client or
  authenticator that ignores `residentKey: required` can register a credential
  that the server accepts but that never appears for usernameless sign-in.
  Challenges for usernameless sign-in are limited per peer (2) and by the
  global cap described below, so an attacker can displace in-progress
  ceremonies, including through NAT or a shared reverse proxy.
- Password login allows 10 attempts per minute per direct peer IP and 20 per
  minute per normalized username, regardless of WebAuthn or CAPTCHA. A successful
  password login clears the username budget; it still uses one peer attempt.
  When the bounded username table is full, previously untracked names receive
  HTTP 429 with `Retry-After` until a slot is available. When the peer table is
  full, untracked peers use smaller shared budgets in fixed buckets.
  Forwarded IP headers and trusted-proxy settings do not change the rate-limit
  key. Clients whose connections arrive from the same reverse proxy or NAT
  share the peer budget and may receive HTTP 429 because of other users'
  attempts. Review the proxy topology and rate limits for the expected login
  traffic and monitor HTTP 429 rates.
- On WebAuthn instances, the legacy method endpoint retains its own budget of
  10 requests per minute per direct peer IP and 20 per tracked normalized
  username. When its username table is full, untracked names are limited only
  by the peer budget. Its peer table uses the same smaller shared budgets when
  full. Login ceremonies retain their separate IP budget. Because a
  usernameless start has no account yet, outstanding login challenges are
  limited per peer (2) and by the global challenge cap instead of an
  account-scoped slot. A retry from that peer replaces its oldest challenge.
  The server sees the direct peer IP, so browsers sharing a NAT or reverse
  proxy can evict each other's in-progress ceremonies. Multiple peers,
  including one client using multiple IPv6 addresses, can still fill the
  global challenge cap.
- A leaked fallback password can sign in to a key-enrolled account if
  password sign-in has been explicitly enabled for that account. Bcrypt,
  rate limits and optional CAPTCHA protect password sign-in; mutations by an
  enrolled actor still require key confirmation for account management and
  global settings writes, including enabling signup or changing provisioning
  defaults. A fallback session still has the account's existing file permissions.
  Legacy passwords are never restored from retired hashes.
- Every release must record source commit, immutable image ID, architecture, and
  the exact unit/browser/restore tests executed. For a GHCR package, record the
  version tag and index digest as well. The mutable `latest` alias tracks the
  most recently published stable index; use its version tag or digest to verify
  provenance or roll back.

## Release gate

```sh
go build ./...
go vet ./...
go test ./...
go build -tags exec_sandbox ./...
go vet -tags exec_sandbox ./...
go test -tags exec_sandbox ./...
docker compose --env-file .env.example config --quiet
```

For a deployable image, also run the browser and restore acceptance tests in
[`tests/e2e/README.md`](../tests/e2e/README.md) against a disposable local
instance. Do not treat a green unit suite as a production deployment approval.

The fork's tag workflow requires frontend and Go checks, virtual FIDO2 browser
acceptance including an upgrade from a pinned pre-fallback binary, and a
disposable Compose/restore run for the same commit. It
records the tested image ID in the CI summary and creates the GitHub release
record. The Docker package workflow separately verifies tag acceptance and
publishes the tested Linux images to `ghcr.io/anigx/filebrowser`.
