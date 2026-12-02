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

### Anmeldung mit Sicherheitsschlüsseln (WebAuthn)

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

Bestätige unter **Einstellungen → Profil → Sicherheitsschlüssel** dein aktuelles
Passwort und registriere einen Schlüssel. Mit dem ersten Schlüssel wird
`requireSecurityKey` automatisch aktiviert; bestehende Sitzungen werden
ungültig. Nach dem Upgrade gilt die Schlüsselpflicht bei neuen Anmeldungen
auch für bereits registrierte Konten. Das bestehende Passwort bleibt
gespeichert, wird aber bei der Anmeldung abgelehnt. Melde dich mit deinem
Schlüssel an und registriere nach Möglichkeit einen Ersatzschlüssel.

Gib bei der Anmeldung deinen Benutzernamen ein. **Mit Sicherheitsschlüssel
anmelden** startet WebAuthn direkt und der Browser kann eine Bestätigung
(z. B. eine PIN) verlangen. **Passwort verwenden** öffnet die Passwortmaske
direkt oder nach einem abgebrochenen oder fehlgeschlagenen Schlüsselversuch.
Die Passwortmaske bleibt für alle sichtbar. Ist `requireSecurityKey` aktiv,
antwortet die Passwortanmeldung wie bei falschen Zugangsdaten, auch wenn
das Passwort stimmt. Ein solches Konto benötigt einen WebAuthn-fähigen Browser.
Ist CAPTCHA aktiviert, muss es vor jedem Anmeldeversuch gelöst werden.

Mit **Allow password sign-in** lässt sich die Passwortanmeldung nach einer
frischen Schlüsselbestätigung wieder freigeben. **Require security key**
schaltet sie wieder ab. Beide Aktionen behalten die registrierten Schlüssel
und melden alle Sitzungen des betroffenen Kontos ab. Konten ohne verwendbares
Passwort müssen zuerst über **Set fallback password** ein neues setzen; alte,
bereits stillgelegte Passwörter werden nicht wiederhergestellt. Das Setzen
allein gibt die Passwortanmeldung nicht frei.

Die authentifizierte API liefert `requireSecurityKey` in der Kontenansicht
und der Schlüsselliste sowie als Vorschau bei der Registrierung. Für eine
explizite Änderung sende `PUT /api/users/{id}` mit `what: "user"`,
`which: ["requireSecurityKey"]`, der ID und dem gewünschten Booleschen Wert
in `data` sowie einem frischen `proof` für `update-key-requirement` und die
Ziel-ID.

**Wiederherstellung:** Ein Administrator kann im Benutzereditor mit einem
eigenen registrierten Schlüssel die Passwortanmeldung für das betroffene
Konto freigeben, ohne dessen Schlüssel zu löschen. Fehlt ein verwendbares
Passwort, kann er dort zunächst ein neues setzen. Sind Schlüssel verloren
oder gestohlen, kann ein Administrator auch **Reset security keys** wählen.
Der Reset bestätigt die Anmeldemethode des Administrators, entfernt alle
Schlüssel des Zielkontos und erlaubt dessen Passwortanmeldung wieder. Beide
Freigabewege erzeugen einen `user-update`-Audit-Eintrag. Kommuniziere ein
Ersatzpasswort über einen sicheren Kanal.

Ohne Zugriff auf ein Administratorkonto stoppe File Browser und führe aus:

```sh
filebrowser --database /path/to/filebrowser.db users recover-password USERNAME
```

Der Befehl fragt das Passwort verdeckt ab, ersetzt es und widerruft Schlüssel
und Sitzungen. Es gibt keine Wiederherstellungscodes oder Passwort-Resets per
E-Mail. Nur ein [Datenbank-Backup](deployment.md#consistent-backup) kann
registrierte Schlüssel wiederherstellen. Verwende keine ältere Programmversion
mit dieser Datenbank, da sie die Schlüsselpflicht nicht durchsetzt.

**Restrisiken:** Nach der Freigabe genügt ein bekanntes Passwort für den
Dateizugriff. Sensible Konto- und Einstellungsänderungen erfordern bei
weiterhin registrierten Schlüsseln eine frische Schlüsselbestätigung.
Ein kompromittiertes Administratorkonto kann den Wiederherstellungsweg
missbrauchen. Beim Start einer WebAuthn-Anmeldung können nicht auffindbare
Schlüssel über `allowCredentials` weiterhin offenlegen, ob Schlüssel für
einen Benutzernamen registriert sind.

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
