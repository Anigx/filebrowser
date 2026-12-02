# Security-key-first login with password fallback

Binding implementation plan; recommendations 8.1–8.4 were approved.
Section 1 describes the original planning brief.

## Steps
- [x] 1. Change the account model and persistence to "key first, password remains valid" (HasSecurityKeys, PasswordFallback, KeyOnly only for legacy accounts)
- [x] 2. Adapt the authentication and step-up paths to the new model (loginStart, assertion, fresh, verifyStart, registerStart, last key)
- [x] 3. Add an endpoint for setting/changing the fallback password with a key proof
- [x] 4. Add a lightweight login-method endpoint with its own rate limit
- [x] 5. Implement the frontend API, login state machine and two-step login view including i18n
- [x] 6. Adapt settings/admin/CLI to the fallback model (SecurityKeys.vue, Profile.vue, User.vue)
- [x] 7. Update docs, spec supersession, E2E and the release gate

## 1. Brief, scope and decisions made

The goal is an implementation-ready plan for a two-step login: first, only the
username is entered. The backend checks whether a security key is registered
for this account. If it is, the WebAuthn flow starts directly; the password
input is then not visible. If it is not, the password input appears. No code
is written and no file in the repository is changed as part of this brief.

### Decision 1 (made): password fallback stays reachable but hidden

When a security key is registered, a password fallback remains reachable. On
the key step, a secondary link **"Use password"** appears for this purpose.
The password input is not part of the default view but is opened only through
this link.

**Important consequence:** Today this is not a pure UI change. In the current
code, registering a security key makes the password technically invalid:

- <code>storage/bolt/user_security.go</code> replaces the password with a hash of a random throwaway password when the first key is registered and stores the old hash as <code>RetiredHash</code>.
- <code>auth/json.go</code> rejects every password sign-in for <code>KeyOnly</code> accounts, even with the previously correct password.
- <code>http/users.go</code>, <code>cmd/users_update.go</code> and the UI prevent password changes for such accounts.
- The docs state explicitly: "The old password stops working."

A working fallback therefore requires a deliberate change to the account
model: **key first, password remains valid as a fallback.** This is a security
decision, not cosmetics. It is implemented and documented in this plan; the
earlier statement "no password fallback" from the 2026-11-26 spec is
superseded.

### Decision 2 (made): no passkeys with autofill for now

Discoverable credentials/passkeys with Conditional UI (login without a
username) are **not implemented now**. They remain a later option and are
only classified in section 7.2. The current approach remains username-based
with non-discoverable credentials (<code>residentKey: discouraged</code>).

## 2. Current state

### 2.1 Login in the frontend today

<code>frontend/src/views/Login.vue</code> currently renders **one** form view:

- Username (<code>autocomplete="username"</code>)
- Password (<code>autocomplete="current-password"</code>, in signup mode <code>new-password</code>)
- In signup mode, additionally a password confirmation
- Optional reCAPTCHA
- Submit "Login" or "Signup"
- Separate button "Sign in with security key" when <code>securityKeysEnabled</code> and not in signup mode
- If WebAuthn is unsupported, a notice that the button is disabled

The decisive current state: **The password field remains visible even for
accounts with a security key.** Such a user therefore sees the password and
the key button at the same time. The button additionally asks for the
username, although it is already in the field.

### 2.2 API endpoints and sequence today

Password login:

1. <code>POST /api/login</code> with <code>{username, password, recaptcha}</code>.
2. <code>http/auth.go:loginHandler</code> calls the configured <code>Auther</code>.
3. <code>auth.JSONAuth.Auth</code> checks reCAPTCHA, loads the user, uses a dummy hash for an unknown or <code>KeyOnly</code> account, compares bcrypt and then explicitly rejects <code>KeyOnly</code>.
4. On success, <code>printToken</code> creates a JWT plus a JTI session; the frontend stores it via <code>parseToken</code>.

Security-key login:

1. <code>POST /api/webauthn/login/start</code> with <code>{username, recaptcha}</code>.
2. <code>securityKeyAuth.guard</code> checks: WebAuthn configured, auth method JSON, <code>Origin</code> (if present) against the configured origin, anonymous rate limit (60/minute per peer IP), sets <code>Cache-Control: no-store</code>.
3. <code>decodeKeyRequest</code> requires exactly <code>application/json</code>, at most 64 KiB, no unknown fields, username 1–256 bytes.
4. reCAPTCHA is checked.
5. <code>Users.Get</code> loads the account; today <code>account.KeyOnly</code> must be true.
6. <code>SecurityKeys.Get</code> loads the private state; the epoch must match the account, at least one key must exist.
7. <code>BeginLogin</code> with <code>WithUserVerification(Required)</code> creates options and session data. The challenge is stored in the <code>keyChallengeCache</code> with purpose <code>login</code>, account ID and epoch for 2 minutes; response <code>{id, publicKey}</code>.
8. Browser: <code>navigator.credentials.get</code> with the supplied <code>allowCredentials</code>.
9. <code>POST /api/webauthn/login/finish</code> with <code>{id, credential}</code>. The cache entry is removed once; <code>assertion</code> loads the account and state again, checks <code>KeyOnly</code>, epoch, origin, signature, user verification, clone warning and updates the signature counter. Then <code>printToken</code>.

The challenge remains bound server-side to the account ID and epoch; the
client cannot freely choose the user at finish.

### 2.3 What WebAuthn is here exactly

- FIDO2/WebAuthn with **non-discoverable credentials**; <code>residentKey: discouraged</code>. Login is username-based; the server sends <code>allowCredentials</code>. There is no passkey/Conditional UI support.
- <code>AuthenticatorAttachment: cross-platform</code>, <code>UserVerification: required</code>, <code>Attestation: none</code>, timeout 2 minutes.
- Up to 5 keys per account; 32-byte handle; credential ID, public key, signature counter and label are stored privately in Bolt, not in the normal user JSON.
- Challenge cache: 1024 entries, 2 minutes TTL, removed once; proofs 1 minute.
- Today the key fully replaces the password; there is no MFA combination.

### 2.4 Configuration

WebAuthn is available only when:

- <code>Settings.AuthMethod == "json"</code> and
- <code>Settings.WebAuthnOrigin</code> is set and normalized.

The origin comes from <code>--webauthn.origin</code>, <code>FB_WEBAUTHN_ORIGIN</code> or <code>filebrowser config set --webauthn.origin=...</code>. Allowed are exact HTTPS origins without a path as well as <code>http://localhost</code> with a port. The RP ID is the hostname. <code>http.NewHandlerWithSettings</code> builds <code>securityKeyAuth</code> only then; with enrolled accounts and an incompatible configuration (non-JSON, hostname change, disabling), the server refuses to start (fail-closed). The frontend receives <code>WebAuthn: true</code> in the bootstrap only with JSON auth plus a configured origin.

### 2.5 Account model and recovery today

- Initial registration: the password is replaced with a random value, <code>RetiredHash</code> is stored, the epoch is incremented, all sessions are invalidated.
- <code>KeyOnly = true</code> with at least one key; <code>JSONAuth</code> refuses the password.
- Removing the last key: only with a new password that must not match the old one.
- Self-service "Switch to password sign-in": confirm the key, set a new password, remove all keys.
- Admin: can manage other users' keys after their own fresh confirmation; when removing the last key, a new password must be set.
- Offline: <code>filebrowser users recover-password &lt;id|username&gt;</code> removes all keys and sets a new password (TTY, without echo).
- A lost key without a second admin/CLI means lockout today. This is exactly what the fallback is meant to mitigate.

### 2.6 Tests and docs that currently codify the opposite

- <code>auth/json_test.go:TestJSONAuthRejectsKeyOnlyAccount</code>
- <code>http/webauthn_test.go:TestWebAuthnLoginAuthorization</code>, <code>TestWebAuthnCredentialManagement</code>
- <code>http/auth_test.go:TestKeyEnrollmentRevokesSession</code>
- <code>storage/bolt/user_security_test.go:TestSecurityStateAtomicAndPrivate</code>
- <code>cmd/webauthn_test.go</code>
- <code>docs/authentication.md</code>, <code>docs/superpowers/specs/2026-11-26-webauthn-login-design.md</code>, <code>docs/security-status.md</code>

These tests and texts must be deliberately updated with the new decision;
they are not an implementation detail.

## 3. Target design and UX

### 3.1 Two-step state machine

The login has three regular states and one signup special state:

1. **Username**: only username, optional reCAPTCHA, button "Continue". No password field.
2. **Security key**: no password field. Either an automatically started key flow or — if the browser may not start the flow automatically — a large button "Confirm security key". Below it the link "Use password" and a recovery hint.
3. **Password**: password field, username visible, link "Change username", submit. The link "Use password" led here.
4. **Signup**: classic single view with username, password, confirmation; no method check, no key button.

Transitions:

- Username + "Continue" → method check.
- <code>securityKey</code> → state 2.
- <code>password</code> → state 3.
- Error/429/network during the method check → error message, "Try again" and "Use password" as an escape hatch.
- "Use password" → state 3, username is preserved.
- "Change username" → state 1, password is discarded.
- Signup on/off → reset to state 1, clear errors and password.

### 3.2 Behavior in edge cases

**WebAuthn not configured** (<code>securityKeysEnabled == false</code>): classic single view with username and password as today. No method check, no key button. This is important for proxy auth, NoAuth and instances without a WebAuthn origin.

**Browser without WebAuthn support**: The method check still runs (it is pure HTTP). If it returns <code>securityKey</code>, the message "This account uses a security key, but this browser cannot use one." appears. Along with it **the password link** (decision 1) and the recovery hint. No password field in the default view. This way a user with a fallback can still get in; a legacy account without a fallback gets a clear message instead of a useless password input.

**Unknown user**: The method check returns <code>password</code>. The password step appears. After submitting, the message remains generic ("Wrong credentials"). There is no "user does not exist" response.

**User without a key**: identical to "unknown": <code>password</code>, password step.

**User with a key and fallback**: <code>securityKey</code>, key step, password only via the link.

**User with a key but no fallback (legacy)**: <code>securityKey</code>, key step, password link present. After submitting a password, the specific message "Password wrong or no fallback password is set for this account yet." appears. Along with it the hint to use the key or contact an administrator. No blanket "wrong credentials".

**Key cancelled/timeout**: message "Confirmation cancelled or expired", button "Try again", password link and recovery hint. The username is preserved. The retry starts a new challenge; the old one is used up or expires.

**Key defective / wrong key**: The browser shows all registered <code>allowCredentials</code>; the user can choose another key. After a failure: retry, password link, hint about a second registered key and recovery. No silent switch to password.

**Method check fails** (429, 5xx, network): error message, "Try again", password link. The password link is a deliberate escape hatch here so that a temporary error does not lock anyone out.

**Signup mode**: username, password, confirmation; no method, no key. After a successful signup, the user is signed in directly with the password as today. Anyone who wants a key afterwards registers it in the settings.

**Captcha**: The widget remains on step 1. The method check does not consume the reCAPTCHA token. Only <code>loginStart</code> or <code>/api/login</code> consumes it. If a key start fails and the token has been consumed, the widget is reset and requested again for the retry. With <code>password</code>, the token remains valid.

**Redirect/logout reason**: <code>route.query.redirect</code> and <code>logout-reason</code> are preserved across all steps; after success, navigation happens as today.

**Accessibility/password managers**: In the key state, the password field is **not rendered** (not merely hidden via CSS) so that password managers do not offer it. In the password state, there is a real form with username and <code>current-password</code>. Errors have <code>role="alert"</code>; the pending state is announced via <code>aria-live</code>; on a step change, focus is set to the first meaningful input or button.

### 3.3 The link "Use password"

- Position: on the key step, below the key button, as a secondary text link (not a submit button).
- Visibility: always on the key step, even without a fallback (decision 1). Without a fallback, the password step explains after the failed attempt that no fallback is set up yet.
- Effect: switches to the password state without losing the username. No repeated method check.
- Security: The link is UI only. The backend allows a password only if the account actually has a valid password (<code>KeyOnly == false</code>).

### 3.4 Automatic start and browser gestures

After <code>securityKey</code>, the key flow is attempted **once automatically**: <code>loginStart</code>, then <code>navigator.credentials.get</code>. Some browsers require immediate user activation; after an <code>await</code> it may have expired. Therefore the visible button "Confirm security key" always remains as a retry. This fulfills "starts directly" without locking out users in browsers that require a gesture.

## 4. API contract

### 4.1 Recommendation: new lightweight endpoint

> **Outdated:** <code>/login/method</code> now answers uniformly with <code>{"method":"securityKey"}</code> without looking up an account. The <code>securityKey</code>/<code>password</code> contract below no longer describes the current behavior.

**<code>POST /api/webauthn/login/method</code>**

Request:

~~~http
POST /api/webauthn/login/method
Content-Type: application/json

{"username":"alice"}
~~~

Response 200:

~~~json
{"method":"securityKey"}
~~~

or

~~~json
{"method":"password"}
~~~

Rules:

- <code>securityKey</code> exactly when the account has at least one key (<code>HasSecurityKeys</code>). The decision does not depend on whether a fallback password exists.
- <code>password</code> for unknown users and for users without keys. Both cases are deliberately indistinguishable.
- No challenge, no session, no cookie, no token, no key metadata (no count, no labels, no IDs).
- <code>Cache-Control: no-store</code>; <code>Content-Type: application/json; charset=utf-8</code>.
- Request is decoded strictly (only <code>username</code>, at most 64 KiB, 1–256 bytes).
- <code>Origin</code> is checked as with the other WebAuthn endpoints, if present.
- Registered only when <code>securityKeyAuth != nil</code>; otherwise the path does not exist (404).

Status codes:

| Code | Meaning |
| --- | --- |
| 200 | Method determined, also for unknown users |
| 400 | No JSON, unknown field, empty/too long username |
| 403 | Cross-origin request |
| 404 | WebAuthn is not configured (route missing) |
| 429 | Lookup rate limit exceeded |
| 500 | Storage error |

Error texts remain the existing generic texts from <code>handle</code> (e.g. <code>400 Bad Request</code>, <code>403 Forbidden</code>, <code>429 Too Many Requests</code>). There is no account-specific error text.

### 4.2 Why a new endpoint and not an extension of loginStart

<code>loginStart</code> is not a status endpoint but the beginning of a ceremony. Extending it with a probe mode would have several disadvantages:

1. **Captcha consumption:** <code>loginStart</code> checks reCAPTCHA before the account check. A probe call would consume the single-use token; the subsequent password sign-in would fail. Changing the check order creates new timing/oracle problems.
2. **Challenge capacity:** A probe mode would have to either create and discard a challenge (cache/DoS load) or return a second response shape outside the challenge contract.
3. **Error semantics:** <code>loginStart</code> deliberately answers unknown user, missing key, invalid captcha and rate limit the same way (403). The UI cannot derive a clean state transition from that.
4. **Rate limit/separation:** A lookup needs a different budget than a ceremony; separate endpoints can be limited and observed independently.
5. **Challenge binding:** The new endpoint cannot issue a challenge and cannot trigger a finish. The binding remains exclusively in <code>loginStart</code>/<code>loginFinish</code>.

The alternative "use <code>loginStart</code> directly as a check" is evaluated in section 7.1.

### 4.3 Existing endpoints remain unchanged at their core

- <code>POST /api/webauthn/login/start</code>: same request/response, same challenge binding. The only functional change: the check will be "at least one key present" instead of "<code>KeyOnly</code>". An account with a key and fallback may start the key flow.
- <code>POST /api/webauthn/login/finish</code>: unchanged; still checks epoch, origin, signature, UV, clone warning and updates the counter.
- <code>POST /api/webauthn/verify/start|finish</code>, <code>register/start|finish</code>, <code>users/{id}</code>, <code>users/{id}/remove</code>: remain, but are changed to <code>HasSecurityKeys</code> instead of <code>KeyOnly</code> where "has keys" is meant.

### 4.4 Additional endpoint for the fallback password

So that decision 1 also works for legacy accounts and for password changes, a key-protected way is needed to set or change a fallback password without removing the keys:

**<code>POST /api/webauthn/users/{id}/fallback-password</code>**

Request:

~~~json
{"newPassword":"...","proof":"..."}
~~~

- Auth: <code>withSelfOrAdmin</code>, <code>guard(..., false)</code>.
- <code>proof</code> comes from <code>verify/start</code> with the new action <code>set-fallback-password</code>, bound to actor, session, target ID, target epoch and action.
- Atomically sets <code>user.Password = new hash</code>, <code>state.PasswordFallback = true</code>, <code>state.RetiredHash = ""</code>; increments the epoch (signs out all sessions, including the current one).
- Response 204; 400 for an invalid/too short password; 403 for a missing/wrong proof; 409 for a stale epoch; 404 for an unknown target.
- Not intended for accounts without keys; there the normal password path applies.

This endpoint is also the way a legacy account sets up a fallback after a successful key sign-in. It is not part of the login flow itself but the secure prerequisite for it.

### 4.5 Rate limits and budgets

- Method check: **10 requests/minute per peer IP** and **20 requests/minute per normalized username**. The map is bounded (e.g. 1024 entries), expired entries are cleaned up; when it is full, only the IP limit is enforced so that an attacker cannot block globally.
- <code>loginStart</code>/<code>loginFinish</code>: existing anonymous budget of 60/minute per peer IP remains.
- Password login on JSON instances with WebAuthn: **10/minute per IP** and **20/minute per username**, in addition to bcrypt and optional captcha. This is new and important because of the fallback.
- Per account at most **8 simultaneously open login challenges**; beyond that, the oldest is evicted or rejected with 429. This prevents an attacker from filling the 1024-entry cache with challenges for a known key account.
- Peer IP is <code>r.RemoteAddr</code> as in the existing guard, not a client-supplied forwarded header. Behind a reverse proxy, the limits apply to the proxy; this is the existing, documented limitation.

## 5. Security

### 5.1 User enumeration via "has keys"

The method endpoint is a **deliberate enrollment oracle**: anyone who knows a username learns whether a key is registered for it. That is the price of the desired UX. Assessment:

- <code>loginStart</code> already reveals enrolled accounts today: it returns 200 plus <code>allowCredentials</code> for key accounts and 403 otherwise. Anyone who can solve the reCAPTCHA token (or when captcha is off) can already observe this.
- If signup is active, <code>POST /api/signup</code> with 409 already reveals existing usernames.
- The new endpoint makes the query cheaper and captcha-free. That increases visibility but not the fundamentally new information.

Countermeasures:

- Unknown and "no key" return identically <code>{"method":"password"}</code>.
- No key count, no labels, no IDs, no account metadata.
- Strict rate limit per IP and per username; no permanent account lockout.
- No differing error texts; 200 also for unknown users.
- No captcha consumption so that the password step still works afterwards.
- Monitoring/log evaluation for high 429 rates; no usernames in the success log.
- Record the docs and residual risk in <code>docs/security-status.md</code>.

Residual risk: An attacker with many IPs can enumerate enrollment for known usernames. This is accepted because the alternative (no method check) prevents the desired UX and because <code>loginStart</code> already discloses the same information. Anyone who does not accept this must move to passkeys/Conditional UI (section 7.2).

### 5.2 Timing

<code>Users.Get</code> already hydrates the security state in the same Bolt transaction (<code>hydrateUserSecurity</code>). The method endpoint therefore needs **no second <code>SecurityKeys.Get</code>**; unknown and known differ only by the single user lookup. This is significantly better than a separate security-store call. In addition, the rate limits apply. Artificial fixed sleeps are discouraged: they cost throughput and are unreliable as protection. If needed, a small constant delay can be measured and added only when a difference is demonstrated.

### 5.3 Brute force and rate limit

The method endpoint checks no credentials and is not a brute-force target. However, the fallback makes password login relevant again for key accounts. Therefore:

- Limit password login on WebAuthn instances (section 4.5).
- If configured, still check reCAPTCHA before the password comparison.
- No permanent lockout, only temporary 429; legitimate users should get back in after a short wait.
- No distinction between "user exists" and "wrong password" in the response.

### 5.4 CSRF and origin

- The method endpoint is a POST with JSON, without a state change and without a cookie. A CSRF token is not required; the guard's existing <code>Origin</code> check remains.
- The fallback-password endpoint is state-changing but requires a valid JWT (X-Auth) and a fresh key proof; a pure cross-site request without a token fails.
- No CORS headers; the application is same-origin.
- <code>/api/login</code> does not check an origin today. This remains so as not to break CLI/reverse-proxy clients; login CSRF is a separate topic and is not additionally tightened here. The fallback link does not change this.

### 5.5 Session and epoch behavior

- The method endpoint creates no session and no challenge.
- <code>loginStart</code> binds the challenge to <code>account.ID</code> and <code>state.Epoch</code>.
- <code>loginFinish</code> reloads the account and state, checks epoch, <code>HasSecurityKeys</code>, origin, signature, UV and clone warning; a stale challenge fails.
- Key registration, fallback password change and removal of the last key increment the epoch and invalidate existing sessions. This is consistent with today's behavior.
- A fallback password login creates a normal JWT with the current <code>SessionVersion</code>; a later epoch increment invalidates it.

### 5.6 No bypass of the password requirement

The UI never decides about authentication. Even if someone manipulates the method endpoint or calls <code>/api/login</code> directly:

- <code>JSONAuth.Auth</code> accepts a password only if the account has a valid password (<code>KeyOnly == false</code>). Legacy accounts without a fallback remain locked.
- <code>loginStart</code> accepts only accounts with at least one key and a matching epoch.
- Sensitive account operations for key accounts still require a fresh key proof; the fallback password is **login only**, not a master key for key management or account deletion.

### 5.7 Risk of the password fallback

With decision 1, sign-in is "password **or** key", no longer "key only". A stolen or reused password can reopen an account even if a key is registered. This is a deliberate weakening compared with today's model. Countermeasures:

- The existing password policy (minimum length, common-password list) still applies; during enrollment it is explained that the current password remains valid as a fallback and must be strong/unique.
- Password login is rate-limited and remains optionally captcha-protected.
- The fallback authorizes no key/account changes; the key is required for that.
- The docs recommend for high-security environments deliberately not using the fallback or choosing a long random password. A later instance option "disable fallback" is possible but not part of this plan.

### 5.8 Lost or defective key

- **Fallback present:** Sign in via "Use password".
- **Fallback forgotten:** An administrator sets a new fallback password via the new endpoint (with their own fresh proof); the keys remain.
- **No fallback (legacy) or everything lost:** Offline <code>filebrowser users recover-password &lt;id|username&gt;</code> on the stopped server; removes all keys and sets a new password. Alternatively, an administrator can reset the keys while assigning a new password.
- **Key defective but a second key present:** The browser offers all <code>allowCredentials</code>; the user chooses the second one. The UI should mention this explicitly.
- **Key defective, no second one:** Fallback or recovery.
- There is still no email reset and no recovery codes. This is a deliberate, documented limitation.

### 5.9 Challenge DoS

The method endpoint makes key accounts easier to find; an attacker could then call <code>loginStart</code> for these accounts without finishing. Countermeasures: existing 60/minute IP limit, new per-account limit of 8 open login challenges, TTL 2 minutes, global 1024 cap with cleanup. The method endpoint itself creates no cache entries.

### 5.10 Residual-risk table

> **Outdated:** the <code>/login/method</code> row below no longer reflects the current behavior: the endpoint now answers uniformly and no longer looks up an account.

| Risk | Assessment | Measure |
| --- | --- | --- |
| Enrollment enumeration via <code>/login/method</code> | medium/low | same response for unknown/no key, rate limits, no metadata, docs |
| Timing difference known/unknown | low | a single hydrated user lookup, rate limits |
| Brute force on fallback password | medium | rate limit, captcha, bcrypt, strong password policy |
| Stolen fallback password | medium | fallback is login only, no key management; docs/warning |
| Challenge cache DoS | medium | per-account cap, TTL, global cap, IP limit |
| Legacy account without fallback | low | clear message, admin/CLI recovery |
| Wrong origin/proxy | low | existing origin check, fail-closed configuration |

## 6. Concrete changes

### 6.1 Backend

**<code>users/users.go</code>**

- New server-only field <code>HasSecurityKeys bool</code> (<code>json:"-" yaml:"-"</code>).
- <code>KeyOnly</code> remains but means precisely: "has keys **and** no usable password" (legacy only). Change the comment accordingly.

**<code>users/security_keys.go</code>**

- Extend <code>SecurityState</code> with <code>PasswordFallback bool</code> (persisted, private, JSON backward-compatible: missing field = false = legacy).
- Comment/docs of the states: <code>Epoch</code>, <code>Handle</code>, <code>Keys</code>, <code>RetiredHash</code>, <code>PasswordFallback</code>.
- <code>ErrKeyOnlyAccount</code> remains for legacy messages.

**<code>storage/bolt/users.go</code>**

- <code>hydrateUserSecurity</code>: <code>HasSecurityKeys = len(state.Keys) != 0</code>; <code>KeyOnly = HasSecurityKeys && !state.PasswordFallback</code>.
- <code>updateApproved</code>: block a password change only when <code>KeyOnly</code> (legacy); allow it for key accounts with a fallback. Continue to tie the username length limit to <code>HasSecurityKeys</code>.
- Set return values <code>user.SessionVersion</code>, <code>user.KeyOnly</code>, <code>user.HasSecurityKeys</code> consistently.

**<code>storage/bolt/user_security.go</code>**

- <code>change</code>:
  - Initial registration (<code>previous keys == 0</code>, new <code>keys &gt; 0</code>): **do not** randomize the password; <code>PasswordFallback = user.Password != ""</code>; <code>RetiredHash = ""</code>; create handle; increment epoch.
  - Key present, key remains: allow a password change when <code>PasswordFallback</code>; otherwise enforce the old hash. <code>PasswordFallback</code> can be set to true by the new endpoint; then adopt the new hash and clear <code>RetiredHash</code>.
  - Remove the last key: with <code>PasswordFallback</code> no new password is needed; with legacy, continue to require a new password different from the old one. Clear handle/<code>RetiredHash</code>.
  - Validation: handle 32 bytes and valid keys, but <code>RetiredHash</code> may be empty.
- <code>UpdateCredential</code> unchanged.
- No secrets in logs/JSON/YAML.

**<code>auth/json.go</code>**

- No fundamental change: <code>KeyOnly</code> remains the rejection for legacy. Adapt the comment and test to the new model: accounts with <code>HasSecurityKeys</code> and <code>PasswordFallback</code> may use a password.

**<code>http/webauthn.go</code>**

- <code>loginStart</code>: <code>!account.KeyOnly</code> → <code>!account.HasSecurityKeys</code>; login continues only for accounts with security keys. The pre-existing <code>len(state.Keys) == 0</code> check (together with the epoch check) rejects the request.
- <code>assertion</code>: <code>!user.KeyOnly</code> → <code>!user.HasSecurityKeys</code>; login continues only for users with security keys. The epoch check remains, and <code>len(state.Keys) == 0</code> also rejects.
- <code>verifyStart</code>: <code>!d.user.KeyOnly</code> → <code>!d.user.HasSecurityKeys</code>.
- <code>fresh</code>: key accounts only with proof; accounts without keys with password. The fallback password authorizes no key/account change.
- <code>registerStart</code>: <code>d.user.LockPassword &amp;&amp; !d.user.KeyOnly</code> → <code>d.user.LockPassword &amp;&amp; !d.user.HasSecurityKeys</code> (lock still prevents initial setup, not adding a backup key).
- <code>remove</code>: load the target account; when removing all keys, require <code>newPassword</code> only when <code>target.KeyOnly</code> (legacy). Otherwise 204 without a new password.
- New handler <code>setFallbackPassword</code>; extend <code>keyOperationAllowed</code> with <code>set-fallback-password</code> for self/admin.
- New handler <code>loginMethod</code>; response <code>{method}</code>; uses <code>account.HasSecurityKeys</code>.
- <code>guard</code>/<code>start</code>/<code>beginAssertion</code>/<code>loginFinish</code> remain unchanged at their core.

**<code>http/webauthn_challenges.go</code>**

- <code>lookupAttempts</code> map and <code>allowLookup(peer, username)</code> for IP and username limits; bounded map, cleanup.
- <code>allowLogin(peer, username)</code> for password login on WebAuthn instances.
- <code>countLogin(actorID)</code> or an equivalent count for the per-account cap; LRU eviction if needed.
- Existing <code>allowAnonymous</code> unchanged.

**<code>http/http.go</code>**

- Register route <code>POST /api/webauthn/login/method</code> with <code>keyAuth.guard(keyAuth.loginMethod, false)</code>.
- Register route <code>POST /api/webauthn/users/{id:[0-9]+}/fallback-password</code> with <code>withSelfOrAdmin</code>.
- Order/subrouter as with existing <code>/webauthn</code> routes.

**<code>http/auth.go</code>**

- Extend <code>userInfo</code> and <code>printToken</code> with <code>HasSecurityKeys</code>; <code>KeyOnly</code> remains.
- <code>loginHandler</code>: on JSON WebAuthn instances, check <code>allowLogin</code> before <code>auther.Auth</code>; 429 when exceeded.
- No change to JWT/session rotation.

**<code>http/users.go</code>**

- <code>authorizeUserChange</code> uses the adapted <code>fresh</code>; <code>KeyOnly</code> remains the 403 condition for legacy.
- <code>userPutHandler</code>: password block continues for <code>targetUser.KeyOnly</code>; for key accounts with a fallback, a password change with a fresh key proof is possible. The UI uses the dedicated endpoint for this.
- No disclosure of <code>HasSecurityKeys</code> via the user API (only in the JWT for the own UI).

**<code>cmd/webauthn.go</code>**

- <code>guardUserImport</code>: <code>u.KeyOnly</code> → <code>u.HasSecurityKeys</code> so that imports do not discard keys.
- <code>validateWebAuthnConfig</code>/<code>guardUserExport</code> remain (use <code>Any()</code>).

**<code>cmd/users_update.go</code>**

- Continue to reject a password change for <code>KeyOnly</code> (legacy); allow it for key accounts with a fallback. No key proof in the CLI; this is an admin/offline tool.

**<code>cmd/users_recover_password.go</code>**

- <code>if !u.KeyOnly</code> → <code>if !u.HasSecurityKeys</code>; recovery applies to every account with keys.
- <code>recoverKeyAccount</code>: also check the new password against the current hash, not only against <code>RetiredHash</code>; removes all keys and sets <code>PasswordFallback = false</code> (no keys left).

### 6.2 Frontend

**<code>frontend/src/api/securityKeys.ts</code>**

- <code>method(username): Promise&lt;"securityKey" | "password"&gt;</code>.
- <code>startLogin(username, recaptcha): Promise&lt;Ceremony&lt;PublicKeyCredentialRequestOptionsJSON&gt;&gt;</code>.
- <code>finishLogin(id, credential): Promise&lt;void&gt;</code> (parse token).
- <code>login(username, recaptcha)</code> remains as a convenience wrapper for start + assertion + finish.
- <code>setFallbackPassword(userId, newPassword, proof)</code>.
- Errors as <code>StatusError</code> with status; no mixing of start and finish errors.

**<code>frontend/src/utils/loginFlow.ts</code> (new)**

- Pure state machine/composable without DOM: <code>username</code>, <code>method</code>, <code>key</code>, <code>password</code>, <code>unsupported</code>, <code>error</code>, <code>pending</code>.
- Transitions and invariants (no password in the key state, username preserved, retry creates a new pending state).
- Thus testable with Vitest without <code>@vue/test-utils</code>.

**<code>frontend/src/views/Login.vue</code>**

- Switch to the state machine; render three steps.
- Step 1: username, captcha, "Continue"; signup link.
- Step 2a: key pending, retry button, "Use password", recovery hint; no password field in the DOM.
- Step 2b: password field, username visible, "Change username", submit.
- Signup: classic single view, no method check.
- Captcha reset after a consumed token; keep redirect/logout reason.
- Focus management and <code>role="alert"</code>/<code>aria-live</code>.

**<code>frontend/src/types/user.d.ts</code>**

- <code>hasSecurityKeys?: boolean</code>; comment on <code>keyOnly</code> (legacy without password).

**<code>frontend/src/components/settings/SecurityKeys.vue</code>**

- <code>keyOnly</code> → <code>hasSecurityKeys</code> for the question "key proof required?".
- Fallback password section: "Set up/change fallback password" with new password + confirmation; calls <code>verify("set-fallback-password", ...)</code> and <code>setFallbackPassword</code>; signs out afterwards.
- "Switch to password sign-in" / "Reset keys": with a fallback no new password is needed; with legacy, still set a password.
- Texts: "Your current password remains valid as a fallback" instead of "becomes invalid".

**<code>frontend/src/views/settings/Profile.vue</code>**

- Hide the password form for <code>hasSecurityKeys</code>; instead link/hint to the fallback section in the security keys. Normal users without keys keep the form.

**<code>frontend/src/views/settings/User.vue</code>**

- Tie key management to <code>hasSecurityKeys</code>.
- When removing the last key, require a new password only for <code>keyOnly</code> (legacy); with a fallback, remove directly.
- Show fallback status ("password fallback set up" / "no fallback").

**<code>frontend/src/utils/auth.ts</code>**

- No structural change; <code>login</code> remains for the password step.

**<code>frontend/src/utils/constants.ts</code>**

- No change; <code>securityKeysEnabled</code> remains the bootstrap switch.

### 6.3 i18n (en/de)

New or changed in <code>frontend/src/i18n/en.json</code> and <code>de.json</code> (fallback remains English):

- <code>login.continue</code>: „Continue“ / „Weiter“
- <code>login.changeUsername</code>: „Change username“ / „Benutzername ändern“
- <code>login.usePassword</code>: „Use password“ / „Passwort verwenden“
- <code>login.checkingMethod</code>: „Checking sign-in method…“ / „Anmeldemethode wird geprüft …“
- <code>login.methodCheckFailed</code>: „Could not check the sign-in method. Try again or use your password.“ / „Die Anmeldemethode konnte nicht geprüft werden. Versuche es erneut oder verwende dein Passwort.“
- <code>login.passwordStepHint</code>: „Enter the password for {username}.“ / „Gib das Passwort für {username} ein.“
- <code>securityKeys.required</code>: „This account uses a security key.“ / „Dieses Konto verwendet einen Sicherheitsschlüssel.“
- <code>securityKeys.unsupportedAccount</code>: „This account uses a security key, but this browser cannot use one. Use a supported browser or sign in with your fallback password.“ / „Dieses Konto verwendet einen Sicherheitsschlüssel, aber dieser Browser kann ihn nicht verwenden. Nutze einen unterstützten Browser oder melde dich mit dem Fallback-Passwort an.“
- <code>securityKeys.retry</code>: „Try again“ / „Erneut versuchen“
- <code>securityKeys.startFailed</code>: „Could not start security-key sign-in. Try again.“ / „Die Anmeldung mit dem Sicherheitsschlüssel konnte nicht gestartet werden. Versuche es erneut.“
- <code>securityKeys.passwordUnavailable</code>: „Password sign-in failed or no fallback password is set for this account. Use your security key or contact an administrator.“ / „Das Passwort ist falsch oder für dieses Konto ist noch kein Fallback-Passwort eingerichtet. Verwende den Sicherheitsschlüssel oder kontaktiere einen Administrator.“
- <code>securityKeys.recoveryHelp</code>: „Lost your key? Use your fallback password, ask an administrator, or run users recover-password on the server.“ / „Schlüssel verloren? Verwende dein Fallback-Passwort, wende dich an einen Administrator oder führe users recover-password auf dem Server aus.“
- <code>securityKeys.fallbackPassword</code>: „Fallback password“ / „Fallback-Passwort“
- <code>securityKeys.setFallbackPassword</code>: „Set fallback password“ / „Fallback-Passwort einrichten“
- <code>securityKeys.changeFallbackPassword</code>: „Change fallback password“ / „Fallback-Passwort ändern“
- <code>securityKeys.fallbackPasswordHint</code>: „Keep a strong password as a fallback in case you lose your key.“ / „Hinterlege ein starkes Passwort als Fallback für den Fall, dass du deinen Schlüssel verlierst.“
- <code>securityKeys.fallbackActive</code>: „A fallback password is set.“ / „Ein Fallback-Passwort ist eingerichtet.“
- <code>securityKeys.fallbackMissing</code>: „No fallback password is set for this account.“ / „Für dieses Konto ist noch kein Fallback-Passwort eingerichtet.“
- <code>securityKeys.confirmFallback</code>: „Verify your security key to set the fallback password.“ / „Bestätige deinen Sicherheitsschlüssel, um das Fallback-Passwort zu setzen.“
- <code>securityKeys.replacesPassword</code> change: „Your current password stays valid as a fallback. Use a strong, unique password.“ / „Dein aktuelles Passwort bleibt als Fallback gültig. Verwende ein starkes, einzigartiges Passwort.“

### 6.4 Tests

**Go**

- <code>http/webauthn_test.go</code>:
  - <code>TestWebAuthnLoginMethodLookup</code>: unknown → password; no key → password; with key → securityKey; legacy → securityKey.
  - <code>TestWebAuthnLoginMethodDoesNotIssueChallenge</code>: cache remains empty, no cookies, only <code>method</code> in the body.
  - <code>TestWebAuthnLoginMethodInputAndOrigin</code>: 400/403/404, <code>Cache-Control</code>.
  - <code>TestWebAuthnLoginMethodRateLimit</code>: 429 after the limit; different IPs separated.
  - <code>TestWebAuthnLoginStartForFallbackAccount</code>: <code>KeyOnly=false</code>, <code>HasSecurityKeys=true</code> → start 200.
  - <code>TestWebAuthnPasswordFallbackLogin</code>: password after enrollment 200; wrong password 403.
  - <code>TestWebAuthnLegacyKeyOnlyRejectsPassword</code>: legacy 403.
  - <code>TestWebAuthnSetFallbackPassword</code>: proof required; password set; epoch incremented; login possible afterwards; keys remain.
  - <code>TestWebAuthnRemoveLastKeyWithFallback</code>: 204 without a new password; legacy requires a new password.
  - <code>TestWebAuthnSensitiveOperationsRequireKeyProof</code>: fallback password authorizes no key/account change; proof does.
- <code>auth/json_test.go</code>: <code>TestJSONAuthPasswordPolicy</code> for "key + fallback allowed" and "legacy KeyOnly rejected".
- <code>http/auth_test.go</code>: adapt <code>TestKeyEnrollmentRevokesSession</code>: the session is still invalidated; password login with the old password is possible again with a fallback; legacy remains locked.
- <code>storage/bolt/user_security_test.go</code>: enrollment keeps the password, <code>PasswordFallback=true</code>, <code>HasSecurityKeys=true</code>, <code>KeyOnly=false</code>; legacy hydration; last key; set fallback.
- <code>cmd/webauthn_test.go</code>: recovery for every account with keys; import/export guards use <code>HasSecurityKeys</code>.
- Race: <code>go test -race ./http ./auth ./storage/bolt ./sessions</code>.

**Frontend**

- <code>frontend/src/api/__tests__/securityKeys.test.ts</code>: <code>method</code> URL/body; <code>startLogin</code>/<code>finishLogin</code>; no token before finish; error status is propagated.
- <code>frontend/src/utils/__tests__/loginFlow.test.ts</code>: transitions, no password in the key state, username preserved, retry, method error, unsupported.
- Extend <code>frontend/src/utils/webauthn.spec.ts</code>: cancel/timeout, missing APIs, no finish calls on cancel.
- Optional, if <code>@vue/test-utils</code> is deliberately added: <code>Login.spec.ts</code> with mocked APIs. Recommendation: the pure state machine first, no new test dependency.

### 6.5 Docs

- <code>docs/authentication.md</code>: rewrite the "Passwordless security keys" section as "Security-key-first login with password fallback"; fix the flow, link, configuration, fallback, legacy migration, recovery, "old password stops working".
- <code>docs/deployment.md</code>: update recovery commands and the fallback hint.
- <code>docs/security-status.md</code>: add the residual risk of method enumeration and the fallback weakening; release gate unchanged.
- <code>docs/superpowers/specs/2026-11-26-webauthn-login-design.md</code>: header note "Superseded in part" with a reference to the new decision; do not delete the historical statement "no password-only fallback" but mark it as superseded.
- New spec <code>docs/superpowers/specs/2026-12-01-security-key-first-login-design.md</code> with decisions, API, threat model, legacy migration.
- New implementation plan <code>docs/superpowers/plans/2026-12-01-security-key-first-login.md</code> (this plan, during implementation).
- <code>CHANGELOG.md</code>: entry under "Unreleased".
- Adjust CLI docs only if help texts change; <code>users recover-password</code> remains materially the same.

## 7. Alternatives

### 7.1 Using loginStart directly as a check

One could do without the new endpoint and call <code>login/start</code> directly after entering the username:

- 200 → key flow starts.
- 403 → password step.

Advantages: no new endpoint, no new oracle surface, one request fewer. Disadvantages:

- With active captcha, the single-use token is consumed by the failed start; password sign-in then fails. Changing the check order creates a timing/oracle problem.
- 403 conflates "no key", "unknown", "invalid captcha", "wrong origin" and "rate limit"; the UI cannot react cleanly.
- For password accounts, every login produces a pointless challenge-path request and is recorded in the error log as 403.
- No separate rate limit for lookups.

The new endpoint is therefore recommended. If the oracle surface must be minimized absolutely, the better alternative is not "loginStart as a check" but passkeys/Conditional UI (7.2).

### 7.2 Passkeys with autofill/Conditional UI (later)

This is the modern, username-less variant:

- Registration with <code>residentKey: required</code> (discoverable credential) and a stable user handle.
- Login with <code>navigator.credentials.get({ publicKey: { challenge, rpId, userVerification }, mediation: "conditional" })</code>; the browser offers passkeys in autofill. <code>allowCredentials</code> remains empty.
- The server needs an index credential ID → user because no username is sent anymore.
- Advantages: no method lookup, no enrollment oracle, better UX, phishing-resistant.
- Costs: existing non-discoverable keys cannot be used for username-less login and must be registered anew; new persistence/index; Conditional UI/browser support; privacy of the user handle; fallback and recovery UI must remain anyway.

Decision: **not now**. The current plan remains with <code>residentKey: discouraged</code> and username-first. The new method API is cut so that a later passkey flow can replace the endpoint without changing the account logic again.

### 7.3 Keep key-only without a password fallback

That would be today's architecture and the safest variant against password leaks. It is rejected by decision 1. The price would be: lost key = lockout until admin/CLI, and the desired link "Use password" would be a lie. Do not implement.

### 7.4 Password + key as real two-factor login

That would be a different product decision: always password **and** key. It is not desired (the user does not want to see password input) and would slow down login. Not part of this plan.

## 8. Open decisions (brief, with recommendation)

The two user decisions are settled. These points remain for implementation:

1. **Legacy migration:** No automatic revival of the old password from <code>RetiredHash</code>. Existing key-only accounts set up a new fallback password after a successful key sign-in (or an admin/CLI sets it). **Recommendation: implement it this way.** Automatic revival would break documented "old password stops working" commitments and possibly reactivate compromised old passwords.
2. **API shape:** <code>POST /api/webauthn/login/method</code> with <code>{"method":"securityKey"|"password"}</code>. **Recommendation: implement it this way.** Clear, testable, separate from the challenge.
3. **Rate limits:** 10/minute IP + 20/minute username for the method check; 10/minute IP + 20/minute username for password login on WebAuthn instances; 8 open login challenges per account. **Recommendation: implement it this way**, values adjustable after a load test.
4. **Captcha on the method check:** Do not consume it server-side; the UI requests it before step 1 when configured; protection via rate limits. **Recommendation: implement it this way.** Consuming it would break the following password sign-in.

## 9. Implementation order (small and testable)

1. **Account model and persistence**
   <code>users/users.go</code>, <code>users/security_keys.go</code>, <code>storage/bolt/users.go</code>, <code>storage/bolt/user_security.go</code>; tests <code>storage/bolt/user_security_test.go</code> and <code>auth/json_test.go</code> red first, then green. Commit: <code>feat(auth): keep password as fallback for security-key accounts</code>.

2. **Auth and step-up paths**
   <code>http/webauthn.go</code> (<code>loginStart</code>, <code>assertion</code>, <code>verifyStart</code>, <code>fresh</code>, <code>registerStart</code>, <code>remove</code>), <code>http/users.go</code>, <code>http/auth.go</code>; tests <code>TestWebAuthnLoginStartForFallbackAccount</code>, <code>TestWebAuthnSensitiveOperationsRequireKeyProof</code>, <code>TestWebAuthnRemoveLastKeyWithFallback</code>, <code>TestKeyEnrollmentRevokesSession</code>. Commit: <code>feat(auth): allow key-first accounts to keep a fallback password</code>.

3. **Fallback password endpoint**
   <code>http/webauthn.go:setFallbackPassword</code>, route in <code>http/http.go</code>, action <code>set-fallback-password</code>; test <code>TestWebAuthnSetFallbackPassword</code>. Commit: <code>feat(auth): set fallback passwords with a fresh key proof</code>.

4. **Method endpoint and limits**
   <code>http/webauthn.go:loginMethod</code>, <code>http/webauthn_challenges.go:allowLookup/allowLogin</code>, route; tests <code>TestWebAuthnLoginMethod*</code>. Commit: <code>feat(auth): expose a rate-limited login method lookup</code>.

5. **Frontend API, state machine and login**
   <code>frontend/src/api/securityKeys.ts</code>, <code>frontend/src/utils/loginFlow.ts</code>, <code>frontend/src/views/Login.vue</code>, <code>frontend/src/types/user.d.ts</code>, i18n; tests <code>securityKeys.test.ts</code>, <code>loginFlow.test.ts</code>, <code>webauthn.spec.ts</code>. Commit: <code>feat(frontend): sign in with a security key first</code>.

6. **Settings, admin and CLI**
   <code>SecurityKeys.vue</code>, <code>Profile.vue</code>, <code>User.vue</code>, <code>cmd/webauthn.go</code>, <code>cmd/users_update.go</code>, <code>cmd/users_recover_password.go</code>; add tests. Commit: <code>feat(settings): manage fallback passwords and key-only legacy accounts</code>.

7. **Docs, E2E, release gate**
   <code>docs/authentication.md</code>, <code>docs/deployment.md</code>, <code>docs/security-status.md</code>, spec/plan, <code>tests/e2e/security_key.py</code>; full checks. Commit: <code>docs(auth): document security-key-first login and recovery</code>.

## 10. Acceptance criteria

- Go: <code>go build ./...</code>, <code>go vet ./...</code>, <code>go test ./...</code>, <code>go test -race ./http ./auth ./storage/bolt ./sessions</code>.
- Frontend: <code>pnpm test</code>, <code>pnpm run typecheck</code>, <code>pnpm run lint</code>, <code>pnpm run build</code>.
- E2E with a virtual FIDO2 authenticator:
  - Username → key step, **no password field in the DOM**.
  - Key login successful; cancellation shows retry + "Use password".
  - "Use password" opens the password step; fallback password works for an account with a fallback.
  - Legacy account without fallback shows the specific message, not "wrong credentials".
  - Browser without WebAuthn shows the unsupported message plus the password link.
  - Signup remains unchanged; captcha is not consumed twice.
  - Redirect after login and logout reason are preserved.
- Docs describe the new flow, the fallback decision, the legacy migration and the recovery paths.
- No password, no proof, no key material in logs, JWTs or generic user payloads.
