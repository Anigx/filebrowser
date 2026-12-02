# Local release acceptance checks

Run only against a **disposable local test instance**, never production data.
The browser scripts require loopback HTTP, a Docker CLI, system Chromium at
`/usr/bin/chromium`, Python 3.11+, and Playwright:

```sh
python3 -m venv /tmp/filebrowser-qa-venv
/tmp/filebrowser-qa-venv/bin/pip install playwright
```

The browser scripts obtain the random bootstrap admin password from test-container
logs, without printing it. If the container has been recreated, supply a private
`QA_PASSWORD_FILE` (mode 0600) containing the test password. Never commit that file.
Defaults: `QA_CONTAINER=filebrowser-filebrowser-1`,
`QA_BASE_URL=http://localhost:8000`. The browser smoke and tab checks expect
the two-stage login. Start the disposable Compose instance with
`FB_WEBAUTHN_ORIGIN` set to the same origin as `QA_BASE_URL`.

```sh
# 110 MiB real browser upload, optional cross-tab rotation during upload,
# request body size checks, SHA-256 download verification, UI logout revocation.
QA_ROTATE_DURING_UPLOAD=1 /tmp/filebrowser-qa-venv/bin/python tests/e2e/browser_smoke.py

# Concurrent tab initialization / rotation and cross-tab logout.
/tmp/filebrowser-qa-venv/bin/python tests/e2e/auth_tabs.py

# Cold tar backup/restore of a real initialized database, user/session and file.
# Creates only temporary directories and an isolated localhost container.
QA_IMAGE=anigx/filebrowser:preproduction-rc python3 tests/e2e/restore.py
```

Browser tests create randomly named `qa-browser-*` files and delete them. Screenshot
output defaults to `/tmp/filebrowser-qa`, overridable via `QA_OUTPUT_DIR`. The restore
test tears down its own container and temporary backup. It does not touch the running
Compose deployment. No real Cloudflare proxy or production server is contacted.

### Admin activity log

Build the frontend and binary first, then run the isolated audit-log check:

```sh
AUDIT_FILEBROWSER_BIN=./filebrowser python tests/e2e/audit_log.py
```

The script starts its own instance with a temporary database and root, uploads,
creates a folder, downloads, renames, downloads through a public share, then
checks the Activity log as an admin and confirms a non-admin has neither the
sidebar tab nor API access. Screenshots are written to `/tmp/opencode/audit-*.png`.

To check the unread badge and CSV export as well, run the notifications/export
script the same way:

```sh
AUDIT_FILEBROWSER_BIN=./filebrowser python tests/e2e/audit_notifications_export.py
```

It generates events as a second user, waits for the live sidebar badge (including
the `99+` cap), opens the log to confirm the badge clears and stays clear after
a reload, downloads a filtered CSV, and checks a non-admin's sidebar and API
access. Outputs are `/tmp/opencode/audit-badge-*.png`,
`/tmp/opencode/audit-csv-*.png` and `/tmp/opencode/audit-csv-sample.csv`.

### Virtual FIDO2 security key

Build the frontend and binary first. The test starts a disposable local
instance with generated credentials and an isolated database:

```sh
python -m playwright install chromium
QA_FILEBROWSER_BIN=./filebrowser python tests/e2e/security_key.py
QA_BASE_PATH='' QA_FILEBROWSER_BIN=./filebrowser python tests/e2e/security_key.py
```

Set `QA_CHROMIUM` to use an existing Chromium-based executable. These tests
use a virtual authenticator, not a physical YubiKey. They cover direct key
sign-in without a method lookup, canceled assertions and retry, password
fallback, unsupported browsers, hanging start/finish requests, redirects,
backup keys and reset, session/target/role checks for real key proofs, global
settings step-up, and signup retry with a local single-use CAPTCHA fixture.
The release gate also requires an upgrade from a real key-only database created by the pinned
pre-fallback version. To include that check locally, supply the pre-change
binary with its matching embedded frontend:

```sh
QA_FILEBROWSER_BIN=./filebrowser QA_LEGACY_FILEBROWSER_BIN=/path/to/old/filebrowser \
  python tests/e2e/security_key.py
```
