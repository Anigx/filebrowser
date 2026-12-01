# Security-key-first login with password fallback

This design supersedes the key-only policy of the
[November 26 WebAuthn design](2026-11-26-webauthn-login-design.md).
The relying party, non-discoverable credentials, required user verification
and explicit origin configuration stay the same.

## Login and account policy

On JSON instances with WebAuthn, the sign-in form starts with a username.
The method lookup either opens the password form or attempts a WebAuthn
assertion. On the key step no password input is mounted. A retry or a second
registered key can be used after cancellation, and **Use password** opens the
fallback explicitly. Unsupported browsers and failed method lookups also offer
that link. Signup and instances without WebAuthn keep the single-form flow.

New enrollments keep their password hash. `HasSecurityKeys` is derived from
the private credential list; `PasswordFallback` indicates a usable password
for an enrolled account. A missing flag denotes a legacy key-only account.
The retired hash is never copied back into the password field. Legacy users
can create a new password with a registered key, or use admin/offline recovery.
Removing the last key keeps a current fallback or requires a replacement for
a legacy account.

## HTTP contracts

`POST /api/webauthn/login/method` accepts only `{"username":"..."}` and returns
`{"method":"securityKey"}` for enrolled accounts or `{"method":"password"}` for
unknown and unenrolled names. It creates neither a session nor a challenge
and does not consume the optional reCAPTCHA token. It is only registered with
WebAuthn enabled, checks `Origin` when present, and sends `Cache-Control: no-store`.

`POST /api/webauthn/users/{id}/fallback-password` accepts `newPassword` and
`proof`. The authenticated owner or an administrator must use a fresh,
single-use `set-fallback-password` key proof bound to the actor's current
session and the target account's current epoch. The update keeps keys,
clears the retired hash and increments the epoch atomically, invalidating
existing sessions. The authenticated key-list endpoint reports fallback
status to the owner or an administrator. The generic user API does not expose
key or fallback state.

The existing assertion start/finish endpoints bind the challenge to the
account and epoch, verify the signature, origin and user verification, and
update the credential counter before issuing a session. An enrolled actor
needs a fresh key proof for sensitive mutations even after a password login.
Enrolled administrators must prove the `update-settings` action to write
global settings. The API replaces the settings as a whole, including signup,
provisioning defaults, rules and commands; the write rechecks the live session,
actor epoch and admin permission in the same transaction.

## Threat model

The method endpoint deliberately reveals whether a known username is enrolled.
Unknown and password-only accounts have identical responses and there are no
credential IDs, counts or labels. Method lookup and password sign-in have
independent limits of 10/minute per IP and 20/minute per normalized username.
When the bounded username map is full, the per-IP limit remains in effect.
The existing ceremony limit remains 60/minute per peer IP, with at most eight
open login challenges per account, at most two of those from one peer, and a
two-minute expiration. Retries replace only that peer's oldest challenge.
At peer-table capacity, fixed overflow buckets throttle untracked peers.

A stolen fallback password can sign in, so enrolled users should choose a
strong unique password. Password checks remain protected by bcrypt and by
CAPTCHA where configured. The method check does not spend the token; the
actual password login or assertion start consumes it. Conditional UI and
discoverable passkeys are outside this design.

See the [implementation plan](../plans/2026-12-01-security-key-first-login.md)
and the [security status](../../security-status.md).
