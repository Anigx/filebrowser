# Authentication

There are three possible authentication methods. Each one of them has its own capabilities and specification. Adding another authentication method is described in [Building File Browser](../CONTRIBUTING.md#authentication-provider).

## JSON Auth (default)

We call it JSON Authentication but it is just the default authentication method and the one that is provided by default if you don't make any changes. It is set by default, but if you've made changes before you can revert to using JSON auth:

```sh
filebrowser config set --auth.method=json
```

This method can also be extended with **reCAPTCHA** verification during login:

```sh
filebrowser config set --auth.method=json \
  --recaptcha.key site-key \
  --recaptcha.secret private-key
```

By default, we use [Google's reCAPTCHA](https://developers.google.com/recaptcha/docs/display) service. If you live in China, or want to use other provider, you can change the host with the following command:

```sh
filebrowser config set --recaptcha.host https://recaptcha.net
```

Where `https://recaptcha.net` is any provider you want.

<a id="passwordless-security-keys-webauthn"></a>
<a id="security-key-first-login-with-password-fallback"></a>

### Signing in with security keys (WebAuthn)

With JSON authentication, users can sign in with a FIDO2 key, such as a
compatible YubiKey. Configure the public browser origin, not the
internal proxy address or a URL containing the application base path.

On v2.64.1 or newer, set `FB_WEBAUTHN_ORIGIN=https://files.example.com` in
the container's environment and recreate the service. The supplied Compose
file reads the value from `.env`. File Browser validates and saves the origin
at startup for both new and existing databases. Without Docker, the server
startup flag `--webauthn.origin` does the same. Startup precedence is flag,
environment, then configuration file. With no startup origin, or an explicitly
empty environment value and no overriding flag, the saved setting is kept.

For a manual database update, stop File Browser and run:

```sh
filebrowser config set --webauthn.origin=https://files.example.com
```

Restart behind the trusted HTTPS proxy. For local tests,
`http://localhost:8000` is supported. Switch enrolled accounts back to
passwords before changing the hostname or leaving JSON authentication. To
turn WebAuthn off, remove the startup setting and clear the stored origin
with `filebrowser config set --webauthn.origin=` while stopped.

Under **Settings → Profile → Security keys**, confirm your current password
and register a key. New keys are created as discoverable credentials
(`residentKey: required`) with a random user handle that is stored per account.
The handle is generated with `crypto/rand` and is not derived from the account
ID, so it cannot be computed for other accounts. The browser or authenticator
must be able to store a discoverable credential; registration fails if it
cannot. With the first key, `requireSecurityKey` is enabled automatically and
existing sessions become invalid. Register a backup key as soon as possible.

At sign-in, choose **Sign in with a security key**. You do **not** need to
enter a username: the browser offers the discoverable passkey for this site and
may ask for confirmation (for example, a PIN). **Use password** opens the
unchanged password form directly or after a cancelled or failed key attempt.
If `requireSecurityKey` is active, password sign-in responds as it does for
wrong credentials, even if the password is correct. Such an account requires a
WebAuthn-capable browser. If CAPTCHA is enabled, it must be solved before every
sign-in attempt.

**Allow password sign-in** re-enables password sign-in after a fresh key
confirmation. **Require security key** disables it again. Both actions keep
the registered keys and sign out all sessions of the affected account.
Accounts without a usable password must first set a new one via **Set
fallback password**; old passwords that have already been retired are not
restored. Setting it alone does not enable password sign-in.

The authenticated API returns `requireSecurityKey` in the account view and
the key list as well as a preview at registration. For an explicit change,
send `PUT /api/users/{id}` with `what: "user"`,
`which: ["requireSecurityKey"]`, the ID and the desired Boolean value in
`data`, plus a fresh `proof` for `update-key-requirement` and the target ID.

### Upgrading from older releases

Key sign-in is now usernameless and uses only discoverable credentials.
Credentials registered by older releases **cannot be used for usernameless
sign-in**. They were not registered with `residentKey: required`, so the
authenticator does not offer them without a username and does not return a
usable user handle; the stored old handle then fails the server's handle
comparison. Whether an authenticator really created a discoverable credential
cannot be verified server-side; the server can only require it in the
registration options and match the stored random handle at sign-in. The old key
cannot be used to recover the account. After signing in with a password,
register a new key; the new registration replaces the old key for usernameless
sign-in. Keep a backup key so that losing one authenticator does not lock you
out.

### Recovery for key-only accounts

An account that can only sign in with an old, non-discoverable key is locked
out after this upgrade. Use the offline CLI path while the server is stopped:

1. Stop File Browser so that no process has the database open.
2. Run the recovery command with the same database file and the username or
   numeric ID of the locked account:

   ```sh
   filebrowser --database /path/to/filebrowser.db users recover-password USERNAME
   ```

3. Enter and confirm a new password. The command reads it without echo,
   removes **all** security keys and revokes the account's sessions.
4. Start File Browser and sign in with the username and the new password.
5. Open **Settings → Profile → Security keys** and register a new security
   key. It is created as a discoverable credential and works with
   **Sign in with a security key** without a username.
6. Register a backup key and store it separately.

The old keys are deleted by this path and cannot be restored from the account.
Only a [database backup](deployment.md#consistent-backup) taken before the
recovery can restore the registered public credentials. The command does not
create recovery codes or send email.

An administrator who can already sign in with a working key can instead open
the user editor and use **Reset security keys**. The reset confirms the
administrator's sign-in method, removes all keys of the target account, and
allows password sign-in again. If the account has no usable password, set a new
one there first. Both approval paths create a `user-update` audit entry.
Communicate a replacement password over a secure channel.

**Residual risks:** After approval, a known password is enough for file
access. Sensitive account and settings changes still require a fresh key
confirmation while keys remain registered. A compromised administrator
account can abuse the recovery path. The WebAuthn login start endpoint no
longer looks up accounts or returns `allowCredentials`, so it does not reveal
whether a username has registered keys. The finish endpoint resolves the
account through a random 32-byte handle that cannot be derived from the account
ID, so its additional work for an existing account cannot be used to enumerate
accounts with keys. An unauthenticated caller can still estimate the number of
stored security states from the scan cost, and the per-peer and global
challenge limits allow in-progress ceremonies to be displaced, also through
NAT or shared proxies. Server-side enforcement of discoverability is not
possible: a client or authenticator that ignores `residentKey: required` can
produce a credential that never works usernameless. The remaining boundary is
the upgrade itself: old non-discoverable credentials cannot be used for key
sign-in and must be replaced as described above.

## Proxy Header

If you have a reverse proxy you want to use to login your users, you do it via our `proxy` authentication method. To configure this method, your proxy must send an HTTP header containing the username of the logged in user:

```sh
filebrowser config set --auth.method=proxy --auth.header=X-My-Header
```

Where `X-My-Header` is the HTTP header provided by your proxy with the username.

> [!WARNING]
> 
> File Browser will blindly trust the provided header. If the proxy can be bypassed, an attacker could simply attach the header and get admin access. Please ensure that File Browser is not accessible from untrusted networks, and that the proxy is correctly configured to strip/overwrite the header from client requests.

## Hook Authentication

The Hook Authentication method in FileBrowser allows developers to delegate user authentication to an external script or program. Instead of validating credentials internally, FileBrowser sends the username and password to a custom command defined by the administrator. This command receives the credentials through environment variables and returns key‑value pairs indicating whether the user should be authenticated, blocked, or passed through.

The hook’s output controls user permissions, scope, locale, and other attributes, making it a powerful and extensible authentication mechanism.

> [!IMPORTANT]
>
> Hook authentication is only available in a binary built with
> `-tags exec_sandbox`. The standard build rejects the configuration and denies
> hook-authenticated logins with a build-level error. See
> [`command-execution.md`](command-execution.md#build-time-gate).

> [!WARNING]
>
> The submitted username and password are attacker-controlled and are handed to your hook command as the `USERNAME` and `PASSWORD` environment variables. File Browser runs the command directly, without a shell, so the values themselves are inert. However, your script must treat them as untrusted: always quote them (`"$USERNAME"`, `"$PASSWORD"`) and never pass them unquoted to a shell, `eval`, `bash -c`, command substitution, or backticks. A hook script that shell-evaluates these values turns any login request into remote code execution.

For example, the following code delegates filebrowser authentication to a PowerShell script on Windows. You can configure any command (for example, a script in Python, Node.js, etc.).

```sh
filebrowser config set --auth.method=hook --auth.command="powershell.exe -File C:\route\to\your\script\auth.ps1"
```

This is the code for the auth.ps1 script

```sh
param()

# Get FileBrowser credentials from environment variables
$username = $env:USERNAME
$password = $env:PASSWORD

# Users dictionary (for testing purposes only)
$users = @{
    "admin" = "kideW48v7-SdE*"
    "test"  = "2sDd3-etrytñK"
}

# Check if the user exists in the dictionary and verify the password
if ($users.ContainsKey($username) -and $users[$username] -eq $password) {

    # Successful authentication
    Write-Output "hook.action=auth"        # Hook action (in this case, "auth", is required for successful authentication)

    Write-Output "user.perm.admin=true"    # Set admin role (all permissions)
    #You can also define specific permissions like this:
    Write-Output "user.perm.execute=true"
    Write-Output "user.perm.create=true"
    Write-Output "user.perm.rename=true"
    Write-Output "user.perm.modify=true"
    Write-Output "user.perm.delete=true"
    Write-Output "user.perm.share=true"
    Write-Output "user.perm.download=true"

    Write-Output "user.locale=es"          # Set language
    Write-Output "user.viewMode=list"      # Set view mode
    Write-Output "user.scope=/"            # Set FileBrowser scope
    Write-Output "user.singleClick=true"   # Set single click user configuration
    Write-Output "user.hideDotfiles=false" # Set hide dot files user configuration

    #Set other configuration
} else {
    # Block authentication
    Write-Output "hook.action=block"
}
```

### Hook Output Format

A hook authentication script must output a series of key–value pairs, one per line, using the format:

```
key=value
```

FileBrowser reads these lines and applies the corresponding authentication action and user configuration.

#### Required Fields

The hook must output one of the following actions:

| Key    | Description |
|--------|------------ |
| hook.action=auth | Authenticates the user. FileBrowser will create or update the user if needed. |
| hook.action=block | Rejects authentication. The login attempt fails. |
| hook.action=pass | Delegates authentication to FileBrowser’s internal password validation. |

For most custom authentication flows, auth or block are used.

Example of a successful authentication:

```sh
hook.action=auth
```

#### Optional User Fields

When `hook.action=auth` is returned, the hook may also define additional user attributes. These fields override FileBrowser defaults and allow full customization of the authenticated user.

1. Permissions
```
user.perm.admin=true
user.perm.execute=true
user.perm.create=true
user.perm.rename=true
user.perm.modify=true
user.perm.delete=true
user.perm.share=true
user.perm.download=true
```
> Setting user.perm.admin=true automatically enables all permissions.

2. User Interface and Behavior
```
user.locale=es
user.viewMode=list
user.singleClick=true
user.hideDotfiles=false
```

3. User Scope
```
user.scope=/
```

## No Authentication

We also provide a no authentication mechanism for users that want to use File Browser privately such in a home network. By setting this authentication method, the user with **id 1** will be used as the default users. Creating more users won't have any effect.

```sh
filebrowser config set --auth.method=noauth
```
