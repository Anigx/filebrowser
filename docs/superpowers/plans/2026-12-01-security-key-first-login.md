# Sicherheitsschlüssel-zuerst-Login mit Passwort-Fallback

Verbindlicher Plan für die Umsetzung; die Empfehlungen 8.1–8.4 wurden
freigegeben. Abschnitt 1 beschreibt den ursprünglichen Planungsauftrag.

## Steps
- [x] 1. Kontomodell und Persistenz auf „Schlüssel zuerst, Passwort bleibt gültig“ umstellen (HasSecurityKeys, PasswordFallback, KeyOnly nur noch für Altbestand)
- [x] 2. Authentifizierungs- und Schritt-Up-Pfade an das neue Modell anpassen (loginStart, assertion, fresh, verifyStart, registerStart, letzter Schlüssel)
- [x] 3. Endpunkt zum Setzen/Ändern des Fallback-Passworts mit Schlüssel-Proof ergänzen
- [x] 4. Leichten Login-Methoden-Endpunkt mit eigenem Rate-Limit ergänzen
- [x] 5. Frontend-API, Login-Zustandsautomat und zweistufige Login-Ansicht inkl. i18n umsetzen
- [x] 6. Einstellungen/Admin/CLI an Fallback-Modell anpassen (SecurityKeys.vue, Profile.vue, User.vue)
- [x] 7. Doku, Spec-Ablösung, E2E und Release-Gate aktualisieren

## 1. Auftrag, Umfang und getroffene Entscheidungen

Ziel ist ein umsetzungsreifer Plan für einen zweistufigen Login: Zuerst wird nur der Benutzername eingegeben. Das Backend prüft, ob für dieses Konto ein Sicherheitsschlüssel hinterlegt ist. Ist das der Fall, startet direkt der WebAuthn-Flow; die Passworteingabe ist dann nicht sichtbar. Ist das nicht der Fall, erscheint die Passworteingabe. Es wird in diesem Auftrag **kein Code geschrieben und keine Datei im Repository geändert**.

### Entscheidung 1 (getroffen): Passwort-Fallback bleibt erreichbar, aber versteckt

Bei hinterlegtem Sicherheitsschlüssel bleibt ein Passwort-Fallback erreichbar. Auf der Schlüssel-Stufe erscheint dafür ein sekundärer Link **„Passwort verwenden“**. Die Passworteingabe ist nicht Teil der Standardansicht, sondern wird erst durch diesen Link geöffnet.

**Wichtige Konsequenz:** Das ist heute keine reine UI-Änderung. Im aktuellen Code macht die Registrierung eines Sicherheitsschlüssels das Passwort technisch ungültig:

- <code>storage/bolt/user_security.go</code> ersetzt beim ersten Schlüssel das Passwort durch einen Hash eines zufälligen Wegwerfpassworts und legt den alten Hash als <code>RetiredHash</code> ab.
- <code>auth/json.go</code> lehnt jede Passwortanmeldung für <code>KeyOnly</code>-Konten ab, selbst mit dem früheren richtigen Passwort.
- <code>http/users.go</code>, <code>cmd/users_update.go</code> und die UI verhindern Passwortänderungen für solche Konten.
- Die Doku sagt ausdrücklich: „The old password stops working.“

Ein funktionierender Fallback erfordert deshalb eine bewusste Änderung des Kontomodells: **Schlüssel zuerst, Passwort bleibt als Fallback gültig.** Das ist eine Sicherheitsentscheidung, keine Kosmetik. Sie wird in diesem Plan umgesetzt und dokumentiert; die frühere Aussage „kein Passwort-Fallback“ aus der Spec vom 2026-11-26 wird abgelöst.

### Entscheidung 2 (getroffen): Passkeys mit Autofill jetzt nicht

Discoverable Credentials/Passkeys mit Conditional UI (Login ohne Benutzername) werden **jetzt nicht umgesetzt**. Sie bleiben eine spätere Option und werden in Abschnitt 7.2 nur eingeordnet. Der aktuelle Ansatz bleibt benutzernamebasiert mit nicht-discoverable Credentials (<code>residentKey: discouraged</code>).

## 2. Ist-Zustand

### 2.1 Login heute im Frontend

<code>frontend/src/views/Login.vue</code> rendert heute **eine** Formularansicht:

- Benutzername (<code>autocomplete="username"</code>)
- Passwort (<code>autocomplete="current-password"</code>, im Signup-Modus <code>new-password</code>)
- im Signup-Modus zusätzlich Passwortwiederholung
- optional reCAPTCHA
- Submit „Login“ bzw. „Signup“
- separate Schaltfläche „Mit Sicherheitsschlüssel anmelden“, wenn <code>securityKeysEnabled</code> und nicht im Signup-Modus
- bei fehlender WebAuthn-Unterstützung ein Hinweis, die Schaltfläche ist deaktiviert

Der entscheidende Ist-Zustand: **Das Passwortfeld bleibt auch für Konten mit Sicherheitsschlüssel sichtbar.** Ein solcher Nutzer sieht also Passwort und Schlüssel-Schaltfläche gleichzeitig. Die Schaltfläche fragt zusätzlich den Benutzernamen ab, obwohl er schon im Feld steht.

### 2.2 API-Endpunkte und Sequenz heute

Passwort-Login:

1. <code>POST /api/login</code> mit <code>{username, password, recaptcha}</code>.
2. <code>http/auth.go:loginHandler</code> ruft den konfigurierten <code>Auther</code> auf.
3. <code>auth.JSONAuth.Auth</code> prüft reCAPTCHA, lädt den Benutzer, verwendet bei unbekanntem oder <code>KeyOnly</code>-Konto einen Dummy-Hash, vergleicht bcrypt und lehnt <code>KeyOnly</code> anschließend explizit ab.
4. Bei Erfolg erzeugt <code>printToken</code> ein JWT plus JTI-Session; das Frontend speichert es über <code>parseToken</code>.

Sicherheitsschlüssel-Login:

1. <code>POST /api/webauthn/login/start</code> mit <code>{username, recaptcha}</code>.
2. <code>securityKeyAuth.guard</code> prüft: WebAuthn konfiguriert, Auth-Methode JSON, <code>Origin</code> (falls vorhanden) gegen die konfigurierte Origin, anonymes Rate-Limit (60/Minute pro Peer-IP), setzt <code>Cache-Control: no-store</code>.
3. <code>decodeKeyRequest</code> verlangt exakt <code>application/json</code>, maximal 64 KiB, keine unbekannten Felder, Benutzername 1–256 Bytes.
4. reCAPTCHA wird geprüft.
5. <code>Users.Get</code> lädt das Konto; heute muss <code>account.KeyOnly</code> wahr sein.
6. <code>SecurityKeys.Get</code> lädt den privaten Zustand; Epoch muss zum Konto passen, mindestens ein Schlüssel muss existieren.
7. <code>BeginLogin</code> mit <code>WithUserVerification(Required)</code> erzeugt Optionen und Sessiondaten. Die Challenge wird mit Zweck <code>login</code>, Konto-ID und Epoch für 2 Minuten im <code>keyChallengeCache</code> abgelegt; Antwort <code>{id, publicKey}</code>.
8. Browser: <code>navigator.credentials.get</code> mit den gelieferten <code>allowCredentials</code>.
9. <code>POST /api/webauthn/login/finish</code> mit <code>{id, credential}</code>. Der Cache-Eintrag wird einmalig entnommen; <code>assertion</code> lädt Konto und Zustand erneut, prüft <code>KeyOnly</code>, Epoch, Origin, Signatur, User Verification, Clone-Warning und aktualisiert den Signaturzähler. Danach <code>printToken</code>.

Die Challenge bleibt serverseitig an Konto-ID und Epoch gebunden; der Client kann den Benutzer im Finish nicht frei wählen.

### 2.3 Was WebAuthn hier genau ist

- FIDO2/WebAuthn mit **nicht-discoverable Credentials**; <code>residentKey: discouraged</code>. Der Login ist benutzernamebasiert; der Server schickt <code>allowCredentials</code>. Es gibt keine Passkey-/Conditional-UI-Unterstützung.
- <code>AuthenticatorAttachment: cross-platform</code>, <code>UserVerification: required</code>, <code>Attestation: none</code>, Timeout 2 Minuten.
- Bis zu 5 Schlüssel pro Konto; 32-Byte-Handle; Credential-ID, Public Key, Signaturzähler und Label liegen privat in Bolt, nicht im normalen User-JSON.
- Challenge-Cache: 1024 Einträge, 2 Minuten TTL, einmalige Entnahme; Proofs 1 Minute.
- Der Schlüssel ersetzt heute das Passwort vollständig; es gibt keine MFA-Kombination.

### 2.4 Konfiguration

WebAuthn ist nur verfügbar, wenn:

- <code>Settings.AuthMethod == "json"</code> und
- <code>Settings.WebAuthnOrigin</code> gesetzt und normalisiert ist.

Die Origin kommt über <code>--webauthn.origin</code>, <code>FB_WEBAUTHN_ORIGIN</code> oder <code>filebrowser config set --webauthn.origin=...</code>. Erlaubt sind exakte HTTPS-Origins ohne Pfad sowie <code>http://localhost</code> mit Port. Die RP-ID ist der Hostname. <code>http.NewHandlerWithSettings</code> baut <code>securityKeyAuth</code> nur dann; bei enrollten Konten und inkompatibler Konfiguration (nicht-JSON, Hostname-Wechsel, Deaktivierung) startet der Server fail-closed nicht. Das Frontend erhält im Bootstrap <code>WebAuthn: true</code> nur bei JSON-Auth plus gesetzter Origin.

### 2.5 Kontomodell und Recovery heute

- Erstregistrierung: Passwort wird durch Zufallswert ersetzt, <code>RetiredHash</code> gespeichert, Epoch erhöht, alle Sessions invalidiert.
- <code>KeyOnly = true</code> bei mindestens einem Schlüssel; <code>JSONAuth</code> verweigert Passwort.
- Letzten Schlüssel entfernen: nur mit neuem Passwort, das nicht dem alten entsprechen darf.
- Self-Service „Zur Passwortanmeldung wechseln“: Schlüssel bestätigen, neues Passwort setzen, alle Schlüssel entfernen.
- Admin: kann Schlüssel anderer Nutzer nach eigener frischer Bestätigung verwalten; beim letzten Schlüssel muss ein neues Passwort gesetzt werden.
- Offline: <code>filebrowser users recover-password &lt;id|username&gt;</code> entfernt alle Schlüssel und setzt ein neues Passwort (TTY, ohne Echo).
- Verlorener Schlüssel ohne zweiten Admin/CLI bedeutet heute Aussperrung. Genau das soll der Fallback entschärfen.

### 2.6 Tests und Doku, die heute das Gegenteil festschreiben

- <code>auth/json_test.go:TestJSONAuthRejectsKeyOnlyAccount</code>
- <code>http/webauthn_test.go:TestWebAuthnLoginAuthorization</code>, <code>TestWebAuthnCredentialManagement</code>
- <code>http/auth_test.go:TestKeyEnrollmentRevokesSession</code>
- <code>storage/bolt/user_security_test.go:TestSecurityStateAtomicAndPrivate</code>
- <code>cmd/webauthn_test.go</code>
- <code>docs/authentication.md</code>, <code>docs/superpowers/specs/2026-11-26-webauthn-login-design.md</code>, <code>docs/security-status.md</code>

Diese Tests und Texte müssen mit der neuen Entscheidung bewusst aktualisiert werden; sie sind kein Implementierungsdetail.

## 3. Zielbild und UX

### 3.1 Zweistufiger Zustandsautomat

Der Login hat drei reguläre Zustände und einen Signup-Sonderzustand:

1. **Benutzername**: nur Benutzername, optional reCAPTCHA, Button „Weiter“. Kein Passwortfeld.
2. **Sicherheitsschlüssel**: kein Passwortfeld. Entweder automatisch gestarteter Schlüssel-Flow oder – wenn der Browser den Flow nicht automatisch starten darf – eine große Schaltfläche „Sicherheitsschlüssel bestätigen“. Darunter der Link „Passwort verwenden“ und ein Recovery-Hinweis.
3. **Passwort**: Passwortfeld, Benutzername sichtbar, Link „Benutzername ändern“, Submit. Der Link „Passwort verwenden“ hat hierher geführt.
4. **Signup**: klassische Einzelansicht mit Benutzername, Passwort, Wiederholung; kein Methoden-Check, keine Schlüssel-Schaltfläche.

Übergänge:

- Benutzername + „Weiter“ → Methoden-Check.
- <code>securityKey</code> → Zustand 2.
- <code>password</code> → Zustand 3.
- Fehler/429/Netzwerk beim Methoden-Check → Fehlermeldung, „Erneut versuchen“ und „Passwort verwenden“ als Ausweg.
- „Passwort verwenden“ → Zustand 3, Benutzername bleibt erhalten.
- „Benutzername ändern“ → Zustand 1, Passwort wird verworfen.
- Signup ein/aus → Zustand 1 zurücksetzen, Fehler und Passwort leeren.

### 3.2 Verhalten in den Randfällen

**WebAuthn nicht konfiguriert** (<code>securityKeysEnabled == false</code>): klassische Einzelansicht mit Benutzername und Passwort wie heute. Kein Methoden-Check, keine Schlüssel-Schaltfläche. Das ist wichtig für Proxy-Auth, NoAuth und Instanzen ohne WebAuthn-Origin.

**Browser ohne WebAuthn-Unterstützung**: Der Methoden-Check läuft trotzdem (er ist reines HTTP). Liefert er <code>securityKey</code>, erscheint die Meldung „Dieses Konto verwendet einen Sicherheitsschlüssel, dieser Browser kann ihn aber nicht verwenden.“ Dazu **der Passwort-Link** (Entscheidung 1) und der Recovery-Hinweis. Kein Passwortfeld in der Standardansicht. So kann ein Nutzer mit Fallback trotzdem hinein; ein Legacy-Konto ohne Fallback bekommt eine klare Meldung statt einer nutzlosen Passworteingabe.

**Unbekannter Benutzer**: Der Methoden-Check liefert <code>password</code>. Es erscheint die Passwortstufe. Nach dem Absenden bleibt die Meldung generisch („Falsche Anmeldedaten“). Es gibt keine „Benutzer existiert nicht“-Antwort.

**Benutzer ohne Schlüssel**: identisch zu „unbekannt“: <code>password</code>, Passwortstufe.

**Benutzer mit Schlüssel und Fallback**: <code>securityKey</code>, Schlüsselstufe, Passwort nur über den Link.

**Benutzer mit Schlüssel, aber ohne Fallback (Legacy)**: <code>securityKey</code>, Schlüsselstufe, Passwort-Link vorhanden. Nach dem Absenden eines Passworts erscheint die spezifische Meldung „Passwort falsch oder für dieses Konto ist noch kein Fallback-Passwort eingerichtet.“ Dazu der Hinweis, den Schlüssel zu verwenden oder einen Administrator zu kontaktieren. Kein pauschales „wrong credentials“.

**Abbruch/Timeout des Schlüssels**: Meldung „Bestätigung abgebrochen oder abgelaufen“, Button „Erneut versuchen“, Passwort-Link und Recovery-Hinweis. Der Benutzername bleibt erhalten. Der Retry startet eine neue Challenge; die alte ist verbraucht oder läuft ab.

**Schlüssel defekt / falscher Schlüssel**: Der Browser zeigt alle registrierten <code>allowCredentials</code>; der Nutzer kann einen anderen Schlüssel wählen. Nach einem Fehlschlag: Retry, Passwort-Link, Hinweis auf einen zweiten registrierten Schlüssel und Recovery. Kein stilles Umschalten auf Passwort.

**Methoden-Check schlägt fehl** (429, 5xx, Netzwerk): Fehlermeldung, „Erneut versuchen“, Passwort-Link. Der Passwort-Link ist hier ein bewusster Ausweg, damit ein temporärer Fehler niemanden aussperrt.

**Signup-Modus**: Benutzername, Passwort, Wiederholung; keine Methode, kein Schlüssel. Nach erfolgreichem Signup wird wie heute direkt mit dem Passwort eingeloggt. Wer danach einen Schlüssel will, registriert ihn in den Einstellungen.

**Captcha**: Das Widget bleibt auf Stufe 1. Der Methoden-Check verbraucht den reCAPTCHA-Token nicht. Erst <code>loginStart</code> oder <code>/api/login</code> verbraucht ihn. Schlägt ein Schlüssel-Start fehl und der Token ist verbraucht, wird das Widget zurückgesetzt und für den Retry neu verlangt. Bei <code>password</code> bleibt der Token gültig.

**Redirect/Logout-Grund**: <code>route.query.redirect</code> und <code>logout-reason</code> bleiben über alle Stufen erhalten; nach Erfolg wird wie heute navigiert.

**Barrierefreiheit/Passwortmanager**: Im Schlüssel-Zustand wird das Passwortfeld **nicht gerendert** (nicht nur per CSS versteckt), damit Passwortmanager es nicht anbieten. Im Passwort-Zustand gibt es ein echtes Formular mit Benutzername und <code>current-password</code>. Fehler haben <code>role="alert"</code>; der Pending-Zustand ist per <code>aria-live</code> angekündigt; beim Stufenwechsel wird der Fokus auf die erste sinnvolle Eingabe bzw. Schaltfläche gesetzt.

### 3.3 Der Link „Passwort verwenden“

- Position: auf der Schlüssel-Stufe, unter der Schlüssel-Schaltfläche, als sekundärer Textlink (kein Submit-Button).
- Sichtbarkeit: immer auf der Schlüssel-Stufe, auch bei fehlendem Fallback (Entscheidung 1). Bei fehlendem Fallback erklärt die Passwortstufe nach dem Fehlversuch, dass noch kein Fallback eingerichtet ist.
- Wirkung: wechselt in den Passwort-Zustand, ohne den Benutzernamen zu verlieren. Kein erneuter Methoden-Check.
- Sicherheit: Der Link ist reine UI. Das Backend erlaubt Passwort nur, wenn das Konto tatsächlich ein gültiges Passwort hat (<code>KeyOnly == false</code>).

### 3.4 Automatischer Start und Browser-Gesten

Nach <code>securityKey</code> wird der Schlüssel-Flow **einmal automatisch** versucht: <code>loginStart</code>, dann <code>navigator.credentials.get</code>. Manche Browser verlangen eine unmittelbare Benutzeraktivierung; nach einem <code>await</code> kann diese abgelaufen sein. Deshalb bleibt die sichtbare Schaltfläche „Sicherheitsschlüssel bestätigen“ immer als Retry vorhanden. Das erfüllt „startet direkt“, ohne Nutzer in Browsern auszusperren, die eine Geste verlangen.

## 4. API-Vertrag

### 4.1 Empfehlung: neuer leichter Endpunkt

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

oder

~~~json
{"method":"password"}
~~~

Regeln:

- <code>securityKey</code> genau dann, wenn das Konto mindestens einen Schlüssel hat (<code>HasSecurityKeys</code>). Die Entscheidung hängt nicht davon ab, ob ein Fallback-Passwort existiert.
- <code>password</code> für unbekannte Benutzer und für Benutzer ohne Schlüssel. Beide Fälle sind bewusst nicht unterscheidbar.
- Kein Challenge, keine Session, kein Cookie, kein Token, keine Schlüssel-Metadaten (keine Anzahl, keine Labels, keine IDs).
- <code>Cache-Control: no-store</code>; <code>Content-Type: application/json; charset=utf-8</code>.
- Request wird strikt dekodiert (nur <code>username</code>, maximal 64 KiB, 1–256 Bytes).
- <code>Origin</code> wird wie bei den anderen WebAuthn-Endpunkten geprüft, wenn vorhanden.
- Nur registriert, wenn <code>securityKeyAuth != nil</code>; sonst existiert der Pfad nicht (404).

Statuscodes:

| Code | Bedeutung |
| --- | --- |
| 200 | Methode ermittelt, auch für unbekannte Benutzer |
| 400 | Kein JSON, unbekanntes Feld, leerer/zu langer Benutzername |
| 403 | Cross-Origin-Request |
| 404 | WebAuthn ist nicht konfiguriert (Route fehlt) |
| 429 | Lookup-Rate-Limit überschritten |
| 500 | Speicherfehler |

Fehlertexte bleiben die bestehenden generischen Texte von <code>handle</code> (z. B. <code>400 Bad Request</code>, <code>403 Forbidden</code>, <code>429 Too Many Requests</code>). Es gibt keinen kontospezifischen Fehlertext.

### 4.2 Warum ein neuer Endpunkt und keine Erweiterung von loginStart

<code>loginStart</code> ist kein Status-Endpunkt, sondern der Beginn einer Zeremonie. Eine Erweiterung um einen Probe-Modus hätte mehrere Nachteile:

1. **Captcha-Verbrauch:** <code>loginStart</code> prüft reCAPTCHA vor der Konto-Prüfung. Ein Probe-Aufruf würde den einmalig verwendbaren Token verbrauchen; die anschließende Passwortanmeldung würde scheitern. Eine Umstellung der Prüfreihenfolge erzeugt neue Timing-/Oracle-Probleme.
2. **Challenge-Kapazität:** Ein Probe-Modus müsste entweder eine Challenge erzeugen und wegwerfen (Cache-/DoS-Last) oder eine zweite Antwortform außerhalb des Challenge-Vertrags liefern.
3. **Fehlersemantik:** <code>loginStart</code> beantwortet unbekannten Benutzer, fehlenden Schlüssel, ungültiges Captcha und Rate-Limit bewusst gleich (403). Die UI kann daraus keinen sauberen Zustandswechsel ableiten.
4. **Rate-Limit/Trennung:** Ein Lookup braucht ein anderes Budget als eine Zeremonie; getrennte Endpunkte lassen sich unabhängig begrenzen und beobachten.
5. **Challenge-Bindung:** Der neue Endpunkt kann keine Challenge ausstellen und kein Finish auslösen. Die Bindung bleibt ausschließlich in <code>loginStart</code>/<code>loginFinish</code>.

Die Alternative „<code>loginStart</code> direkt als Check verwenden“ wird in Abschnitt 7.1 bewertet.

### 4.3 Bestehende Endpunkte bleiben im Kern unverändert

- <code>POST /api/webauthn/login/start</code>: gleicher Request/Response, gleiche Challenge-Bindung. Einzige fachliche Änderung: Die Prüfung lautet künftig „mindestens ein Schlüssel vorhanden“ statt „<code>KeyOnly</code>“. Ein Konto mit Schlüssel und Fallback darf den Schlüssel-Flow starten.
- <code>POST /api/webauthn/login/finish</code>: unverändert; prüft weiterhin Epoch, Origin, Signatur, UV, Clone-Warning und aktualisiert den Zähler.
- <code>POST /api/webauthn/verify/start|finish</code>, <code>register/start|finish</code>, <code>users/{id}</code>, <code>users/{id}/remove</code>: bleiben, werden aber auf <code>HasSecurityKeys</code> statt <code>KeyOnly</code> umgestellt, wo es um „hat Schlüssel“ geht.

### 4.4 Zusatz-Endpunkt für das Fallback-Passwort

Damit Entscheidung 1 auch für Legacy-Konten und für Passwortänderungen funktioniert, braucht es einen schlüsselgeschützten Weg, ein Fallback-Passwort zu setzen oder zu ändern, ohne die Schlüssel zu entfernen:

**<code>POST /api/webauthn/users/{id}/fallback-password</code>**

Request:

~~~json
{"newPassword":"...","proof":"..."}
~~~

- Auth: <code>withSelfOrAdmin</code>, <code>guard(..., false)</code>.
- <code>proof</code> kommt aus <code>verify/start</code> mit der neuen Aktion <code>set-fallback-password</code>, gebunden an Actor, Session, Ziel-ID, Ziel-Epoch und Aktion.
- Setzt atomar <code>user.Password = neuer Hash</code>, <code>state.PasswordFallback = true</code>, <code>state.RetiredHash = ""</code>; erhöht die Epoch (meldet alle Sessions ab, auch die aktuelle).
- Antwort 204; 400 bei ungültigem/zu kurzem Passwort; 403 bei fehlendem/falschem Proof; 409 bei stale Epoch; 404 bei unbekanntem Ziel.
- Nicht für Konten ohne Schlüssel gedacht; dort gilt der normale Passwortweg.

Dieser Endpunkt ist auch der Weg, wie ein Legacy-Konto nach einer erfolgreichen Schlüsselanmeldung einen Fallback einrichtet. Er ist nicht Teil des Login-Flows selbst, sondern die sichere Voraussetzung dafür.

### 4.5 Rate-Limits und Budgets

- Methoden-Check: **10 Anfragen/Minute pro Peer-IP** und **20 Anfragen/Minute pro normalisiertem Benutzernamen**. Die Map ist begrenzt (z. B. 1024 Einträge), abgelaufene Einträge werden bereinigt; ist sie voll, wird nur noch das IP-Limit durchgesetzt, damit ein Angreifer nicht global blockieren kann.
- <code>loginStart</code>/<code>loginFinish</code>: bestehendes anonymes Budget 60/Minute pro Peer-IP bleibt.
- Passwort-Login auf JSON-Instanzen mit WebAuthn: **10/Minute pro IP** und **20/Minute pro Benutzername**, zusätzlich zu bcrypt und optionalem Captcha. Das ist neu und wegen des Fallbacks wichtig.
- Pro Konto höchstens **8 gleichzeitig offene Login-Challenges**; darüber wird die älteste verdrängt oder mit 429 abgelehnt. Das verhindert, dass ein Angreifer den 1024er-Cache mit Challenges für ein bekanntes Schlüssel-Konto füllt.
- Peer-IP ist <code>r.RemoteAddr</code> wie im bestehenden Guard, nicht ein vom Client gelieferter Forwarded-Header. Hinter einem Reverse Proxy gelten die Limits für den Proxy; das ist die bestehende, dokumentierte Einschränkung.

## 5. Sicherheit

### 5.1 User-Enumeration durch „hat Schlüssel“

Der Methoden-Endpunkt ist ein **bewusstes Enrollment-Oracle**: Wer einen Benutzernamen kennt, erfährt, ob dafür ein Schlüssel hinterlegt ist. Das ist der Preis für die gewünschte UX. Bewertung:

- <code>loginStart</code> verrät enrollte Konten heute bereits: Es liefert 200 plus <code>allowCredentials</code> für Schlüssel-Konten und 403 sonst. Wer den reCAPTCHA-Token lösen kann (oder wenn Captcha aus ist), kann das schon jetzt beobachten.
- Ist Signup aktiv, verrät <code>POST /api/signup</code> mit 409 bereits existierende Benutzernamen.
- Der neue Endpunkt macht die Abfrage billiger und ohne Captcha. Das erhöht die Sichtbarkeit, aber nicht die grundsätzlich neue Information.

Gegenmaßnahmen:

- Unbekannt und „kein Schlüssel“ liefern identisch <code>{"method":"password"}</code>.
- Keine Schlüsselanzahl, keine Labels, keine IDs, keine Konto-Metadaten.
- Striktes Rate-Limit pro IP und pro Benutzername; keine dauerhafte Kontosperre.
- Keine unterschiedlichen Fehlertexte; 200 auch für unbekannte Benutzer.
- Kein Captcha-Verbrauch, damit die Passwortstufe danach funktioniert.
- Monitoring/Log-Auswertung auf hohe 429-Raten; keine Benutzernamen im Erfolgs-Log.
- Doku und Restrisiko in <code>docs/security-status.md</code> festhalten.

Restrisiko: Ein Angreifer mit vielen IPs kann Enrollment für bekannte Benutzernamen enumerieren. Das wird akzeptiert, weil die Alternative (kein Methoden-Check) die gewünschte UX verhindert und weil <code>loginStart</code> dieselbe Information bereits preisgibt. Wer das nicht akzeptiert, muss auf Passkeys/Conditional UI (Abschnitt 7.2) wechseln.

### 5.2 Timing

<code>Users.Get</code> hydratisiert den Sicherheitszustand bereits in derselben Bolt-Transaktion (<code>hydrateUserSecurity</code>). Der Methoden-Endpunkt braucht daher **keinen zweiten <code>SecurityKeys.Get</code>**; unbekannt und bekannt unterscheiden sich nur durch den einen User-Lookup. Das ist deutlich besser als ein separater Security-Store-Aufruf. Zusätzlich greifen die Rate-Limits. Von künstlichen festen Sleeps wird abgeraten: Sie kosten Durchsatz und sind als Schutz unzuverlässig. Bei Bedarf kann ein kleiner, konstanter Delay gemessen und nur bei nachgewiesenem Unterschied ergänzt werden.

### 5.3 Brute-Force und Rate-Limit

Der Methoden-Endpunkt prüft keine Credentials und ist kein Brute-Force-Ziel. Der Fallback macht aber den Passwort-Login für Schlüssel-Konten wieder relevant. Deshalb:

- Passwort-Login auf WebAuthn-Instanzen limitieren (Abschnitt 4.5).
- reCAPTCHA, falls konfiguriert, weiterhin vor dem Passwortvergleich prüfen.
- Keine dauerhafte Sperre, nur temporäre 429; legitime Nutzer sollen nach kurzer Wartezeit wieder hinein.
- Keine Unterscheidung „Benutzer existiert“ vs. „Passwort falsch“ im Response.

### 5.4 CSRF und Origin

- Der Methoden-Endpunkt ist ein POST mit JSON, ohne Zustandsänderung und ohne Cookie. Ein CSRF-Token ist nicht erforderlich; der bestehende <code>Origin</code>-Check des Guards bleibt.
- Der Fallback-Passwort-Endpunkt ist zustandsändernd, benötigt aber ein gültiges JWT (X-Auth) und einen frischen Schlüssel-Proof; ein reiner Cross-Site-Request ohne Token scheitert.
- Keine CORS-Header; die Anwendung ist same-origin.
- <code>/api/login</code> prüft heute keine Origin. Das bleibt so, um CLI/Reverse-Proxy-Clients nicht zu brechen; Login-CSRF ist ein separates Thema und wird hier nicht zusätzlich verschärft. Der Fallback-Link ändert daran nichts.

### 5.5 Session- und Epoch-Verhalten

- Der Methoden-Endpunkt erzeugt keine Session und keine Challenge.
- <code>loginStart</code> bindet die Challenge an <code>account.ID</code> und <code>state.Epoch</code>.
- <code>loginFinish</code> lädt Konto und Zustand neu, prüft Epoch, <code>HasSecurityKeys</code>, Origin, Signatur, UV und Clone-Warning; eine veraltete Challenge schlägt fehl.
- Schlüsselregistrierung, Fallback-Passwort-Änderung und Entfernen des letzten Schlüssels erhöhen die Epoch und invalidieren bestehende Sessions. Das ist konsistent mit dem heutigen Verhalten.
- Ein Fallback-Passwort-Login erzeugt ein normales JWT mit der aktuellen <code>SessionVersion</code>; eine spätere Epoch-Erhöhung entwertet es.

### 5.6 Keine Umgehung der Passwortpflicht

Die UI entscheidet nie über die Authentifizierung. Auch wenn jemand den Methoden-Endpunkt manipuliert oder direkt <code>/api/login</code> aufruft:

- <code>JSONAuth.Auth</code> akzeptiert ein Passwort nur, wenn das Konto ein gültiges Passwort hat (<code>KeyOnly == false</code>). Legacy-Konten ohne Fallback bleiben gesperrt.
- <code>loginStart</code> akzeptiert nur Konten mit mindestens einem Schlüssel und passender Epoch.
- Sensible Kontooperationen für Schlüssel-Konten verlangen weiterhin einen frischen Schlüssel-Proof; das Fallback-Passwort ist **nur Login**, kein Generalschlüssel für Schlüsselverwaltung oder Kontolöschung.

### 5.7 Risiko des Passwort-Fallbacks

Mit Entscheidung 1 ist die Anmeldung „Passwort **oder** Schlüssel“, nicht mehr „nur Schlüssel“. Ein gestohlenes oder wiederverwendetes Passwort kann ein Konto wieder öffnen, auch wenn ein Schlüssel registriert ist. Das ist eine bewusste Abschwächung gegenüber dem heutigen Modell. Gegenmaßnahmen:

- Bestehende Passwortrichtlinie (Mindestlänge, Common-Password-Liste) gilt weiter; beim Enrollen wird erklärt, dass das aktuelle Passwort als Fallback gültig bleibt und stark/einzigartig sein muss.
- Passwort-Login wird rate-limitiert und bleibt optional captcha-geschützt.
- Der Fallback autorisiert keine Schlüssel-/Kontoänderungen; dafür ist der Schlüssel nötig.
- Doku empfiehlt für Hochsicherheitsumgebungen, den Fallback bewusst nicht zu nutzen bzw. das Passwort lang und zufällig zu wählen. Eine spätere Instanz-Option „Fallback deaktivieren“ ist möglich, aber nicht Teil dieses Plans.

### 5.8 Verlorener oder defekter Schlüssel

- **Fallback vorhanden:** Über „Passwort verwenden“ anmelden.
- **Fallback vergessen:** Ein Administrator setzt über den neuen Endpunkt ein neues Fallback-Passwort (mit eigenem frischem Proof); die Schlüssel bleiben erhalten.
- **Kein Fallback (Legacy) oder alles verloren:** Offline <code>filebrowser users recover-password &lt;id|username&gt;</code> auf dem gestoppten Server; entfernt alle Schlüssel und setzt ein neues Passwort. Alternativ kann ein Administrator die Schlüssel mit neuer Passwortvergabe zurücksetzen.
- **Schlüssel defekt, aber zweiter Schlüssel vorhanden:** Der Browser bietet alle <code>allowCredentials</code> an; der Nutzer wählt den zweiten. Die UI soll das ausdrücklich erwähnen.
- **Schlüssel defekt, kein zweiter:** Fallback oder Recovery.
- Es gibt weiterhin keinen E-Mail-Reset und keine Recovery-Codes. Das ist eine bewusste, dokumentierte Einschränkung.

### 5.9 Challenge-DoS

Der Methoden-Endpunkt macht Schlüssel-Konten leichter auffindbar; ein Angreifer könnte danach <code>loginStart</code> für diese Konten aufrufen, ohne zu finishen. Gegenmaßnahmen: bestehendes 60/Minute-IP-Limit, neues Pro-Konto-Limit von 8 offenen Login-Challenges, TTL 2 Minuten, globaler 1024er-Deckel mit Bereinigung. Der Methoden-Endpunkt selbst erzeugt keine Cache-Einträge.

### 5.10 Restrisiko-Tabelle

| Risiko | Bewertung | Maßnahme |
| --- | --- | --- |
| Enrollment-Enumeration über <code>/login/method</code> | mittel/niedrig | gleiche Antwort für unbekannt/kein Schlüssel, Rate-Limits, keine Metadaten, Doku |
| Timing-Unterschied bekannt/unbekannt | niedrig | ein einziger hydratisierter User-Lookup, Rate-Limits |
| Brute-Force auf Fallback-Passwort | mittel | Rate-Limit, Captcha, bcrypt, starke Passwortrichtlinie |
| Gestohlenes Fallback-Passwort | mittel | Fallback nur Login, keine Schlüsselverwaltung; Doku/Warnung |
| Challenge-Cache-DoS | mittel | Pro-Konto-Cap, TTL, globaler Cap, IP-Limit |
| Legacy-Konto ohne Fallback | niedrig | klare Meldung, Admin/CLI-Recovery |
| Falsche Origin/Proxy | niedrig | bestehender Origin-Check, fail-closed-Konfiguration |

## 6. Konkrete Änderungen

### 6.1 Backend

**<code>users/users.go</code>**

- Neues server-only Feld <code>HasSecurityKeys bool</code> (<code>json:"-" yaml:"-"</code>).
- <code>KeyOnly</code> bleibt, bedeutet aber präzise: „hat Schlüssel **und** kein nutzbares Passwort“ (nur Legacy). Kommentar entsprechend ändern.

**<code>users/security_keys.go</code>**

- <code>SecurityState</code> um <code>PasswordFallback bool</code> erweitern (persistiert, privat, JSON backward-compatible: fehlendes Feld = false = Legacy).
- Kommentar/Doku der Zustände: <code>Epoch</code>, <code>Handle</code>, <code>Keys</code>, <code>RetiredHash</code>, <code>PasswordFallback</code>.
- <code>ErrKeyOnlyAccount</code> bleibt für Legacy-Meldungen.

**<code>storage/bolt/users.go</code>**

- <code>hydrateUserSecurity</code>: <code>HasSecurityKeys = len(state.Keys) != 0</code>; <code>KeyOnly = HasSecurityKeys && !state.PasswordFallback</code>.
- <code>updateApproved</code>: Passwortänderung nur blockieren, wenn <code>KeyOnly</code> (Legacy); für Schlüssel-Konten mit Fallback erlauben. Username-Längenlimit weiter an <code>HasSecurityKeys</code> knüpfen.
- Rückgabewerte <code>user.SessionVersion</code>, <code>user.KeyOnly</code>, <code>user.HasSecurityKeys</code> konsistent setzen.

**<code>storage/bolt/user_security.go</code>**

- <code>change</code>:
  - Erstregistrierung (<code>previous keys == 0</code>, neue <code>keys &gt; 0</code>): Passwort **nicht** randomisieren; <code>PasswordFallback = user.Password != ""</code>; <code>RetiredHash = ""</code>; Handle erzeugen; Epoch erhöhen.
  - Schlüssel vorhanden, Schlüssel bleiben: bei <code>PasswordFallback</code> Passwortänderung zulassen; sonst alten Hash erzwingen. <code>PasswordFallback</code> kann durch den neuen Endpunkt auf true gesetzt werden; dann den neuen Hash übernehmen und <code>RetiredHash</code> leeren.
  - Letzten Schlüssel entfernen: bei <code>PasswordFallback</code> kein neues Passwort nötig; bei Legacy weiterhin neues, vom alten verschiedenes Passwort verlangen. Handle/<code>RetiredHash</code> leeren.
  - Validierung: Handle 32 Bytes und gültige Keys, aber <code>RetiredHash</code> darf leer sein.
- <code>UpdateCredential</code> unverändert.
- Keine Secrets in Logs/JSON/YAML.

**<code>auth/json.go</code>**

- Keine grundlegende Änderung: <code>KeyOnly</code> bleibt die Ablehnung für Legacy. Kommentar und Test an das neue Modell anpassen: Konten mit <code>HasSecurityKeys</code> und <code>PasswordFallback</code> dürfen Passwort.

**<code>http/webauthn.go</code>**

- <code>loginStart</code>: <code>!account.KeyOnly</code> → <code>len(state.Keys) == 0</code>; Epoch-Prüfung bleibt.
- <code>assertion</code>: <code>!user.KeyOnly</code> entfernen; stattdessen <code>len(state.Keys) == 0</code> und Epoch prüfen.
- <code>verifyStart</code>: <code>!d.user.KeyOnly</code> → <code>!d.user.HasSecurityKeys</code>.
- <code>fresh</code>: Schlüssel-Konten nur mit Proof; Konten ohne Schlüssel mit Passwort. Das Fallback-Passwort autorisiert keine Schlüssel-/Kontoänderung.
- <code>registerStart</code>: <code>d.user.LockPassword &amp;&amp; !d.user.KeyOnly</code> → <code>d.user.LockPassword &amp;&amp; !d.user.HasSecurityKeys</code> (Lock verhindert weiterhin die Ersteinrichtung, nicht das Hinzufügen eines Backup-Schlüssels).
- <code>remove</code>: Zielkonto laden; beim Entfernen aller Schlüssel <code>newPassword</code> nur verlangen, wenn <code>target.KeyOnly</code> (Legacy). Sonst 204 ohne neues Passwort.
- Neuer Handler <code>setFallbackPassword</code>; <code>keyOperationAllowed</code> um <code>set-fallback-password</code> für Self/Admin erweitern.
- Neuer Handler <code>loginMethod</code>; Antwort <code>{method}</code>; nutzt <code>account.HasSecurityKeys</code>.
- <code>guard</code>/<code>start</code>/<code>beginAssertion</code>/<code>loginFinish</code> bleiben im Kern unverändert.

**<code>http/webauthn_challenges.go</code>**

- <code>lookupAttempts</code>-Map und <code>allowLookup(peer, username)</code> für IP- und Benutzername-Limits; begrenzte Map, Bereinigung.
- <code>allowLogin(peer, username)</code> für den Passwort-Login auf WebAuthn-Instanzen.
- <code>countLogin(actorID)</code> oder äquivalente Zählung für den Pro-Konto-Cap; ggf. LRU-Verdrängung.
- Bestehendes <code>allowAnonymous</code> unverändert.

**<code>http/http.go</code>**

- Route <code>POST /api/webauthn/login/method</code> mit <code>keyAuth.guard(keyAuth.loginMethod, false)</code> registrieren.
- Route <code>POST /api/webauthn/users/{id:[0-9]+}/fallback-password</code> mit <code>withSelfOrAdmin</code> registrieren.
- Reihenfolge/Subrouter wie bestehende <code>/webauthn</code>-Routen.

**<code>http/auth.go</code>**

- <code>userInfo</code> und <code>printToken</code> um <code>HasSecurityKeys</code> erweitern; <code>KeyOnly</code> bleibt.
- <code>loginHandler</code>: auf JSON-WebAuthn-Instanzen <code>allowLogin</code> vor <code>auther.Auth</code> prüfen; 429 bei Überschreitung.
- Keine Änderung an JWT-/Session-Rotation.

**<code>http/users.go</code>**

- <code>authorizeUserChange</code> nutzt das angepasste <code>fresh</code>; <code>KeyOnly</code> bleibt die 403-Bedingung für Legacy.
- <code>userPutHandler</code>: Passwortblock weiterhin für <code>targetUser.KeyOnly</code>; für Schlüssel-Konten mit Fallback ist eine Passwortänderung mit frischem Schlüssel-Proof möglich. Die UI nutzt dafür den dedizierten Endpunkt.
- Keine Preisgabe von <code>HasSecurityKeys</code> über die User-API (nur im JWT für die eigene UI).

**<code>cmd/webauthn.go</code>**

- <code>guardUserImport</code>: <code>u.KeyOnly</code> → <code>u.HasSecurityKeys</code>, damit Importe keine Schlüssel verwerfen.
- <code>validateWebAuthnConfig</code>/<code>guardUserExport</code> bleiben (nutzen <code>Any()</code>).

**<code>cmd/users_update.go</code>**

- Passwortänderung für <code>KeyOnly</code> (Legacy) weiterhin ablehnen; für Schlüssel-Konten mit Fallback erlauben. Kein Schlüssel-Proof im CLI; das ist ein Admin-/Offline-Werkzeug.

**<code>cmd/users_recover_password.go</code>**

- <code>if !u.KeyOnly</code> → <code>if !u.HasSecurityKeys</code>; Recovery gilt für jedes Konto mit Schlüsseln.
- <code>recoverKeyAccount</code>: neues Passwort auch gegen den aktuellen Hash prüfen, nicht nur gegen <code>RetiredHash</code>; entfernt alle Schlüssel und setzt <code>PasswordFallback = false</code> (keine Schlüssel mehr).

### 6.2 Frontend

**<code>frontend/src/api/securityKeys.ts</code>**

- <code>method(username): Promise&lt;"securityKey" | "password"&gt;</code>.
- <code>startLogin(username, recaptcha): Promise&lt;Ceremony&lt;PublicKeyCredentialRequestOptionsJSON&gt;&gt;</code>.
- <code>finishLogin(id, credential): Promise&lt;void&gt;</code> (Token parsen).
- <code>login(username, recaptcha)</code> bleibt als Komfort-Wrapper für Start + Assertion + Finish.
- <code>setFallbackPassword(userId, newPassword, proof)</code>.
- Fehler als <code>StatusError</code> mit Status; keine Vermischung von Start- und Finish-Fehlern.

**<code>frontend/src/utils/loginFlow.ts</code> (neu)**

- Reiner Zustandsautomat/Composable ohne DOM: <code>username</code>, <code>method</code>, <code>key</code>, <code>password</code>, <code>unsupported</code>, <code>error</code>, <code>pending</code>.
- Übergänge und Invarianten (kein Passwort im Key-Zustand, Benutzername bleibt erhalten, Retry erzeugt neuen Pending-Zustand).
- So testbar mit Vitest ohne <code>@vue/test-utils</code>.

**<code>frontend/src/views/Login.vue</code>**

- Auf den Zustandsautomaten umstellen; drei Stufen rendern.
- Stufe 1: Benutzername, Captcha, „Weiter“; Signup-Link.
- Stufe 2a: Schlüssel-Pending, Retry-Button, „Passwort verwenden“, Recovery-Hinweis; kein Passwortfeld im DOM.
- Stufe 2b: Passwortfeld, Benutzername sichtbar, „Benutzername ändern“, Submit.
- Signup: klassische Einzelansicht, kein Methoden-Check.
- Captcha-Reset nach verbrauchtem Token; Redirect/Logout-Grund beibehalten.
- Fokusmanagement und <code>role="alert"</code>/<code>aria-live</code>.

**<code>frontend/src/types/user.d.ts</code>**

- <code>hasSecurityKeys?: boolean</code>; Kommentar zu <code>keyOnly</code> (Legacy ohne Passwort).

**<code>frontend/src/components/settings/SecurityKeys.vue</code>**

- <code>keyOnly</code> → <code>hasSecurityKeys</code> für die Frage „Schlüssel-Proof nötig?“.
- Fallback-Passwort-Bereich: „Fallback-Passwort einrichten/ändern“ mit neuem Passwort + Bestätigung; ruft <code>verify("set-fallback-password", ...)</code> und <code>setFallbackPassword</code>; meldet danach ab.
- „Zur Passwortanmeldung wechseln“ / „Schlüssel zurücksetzen“: bei Fallback kein neues Passwort nötig; bei Legacy weiterhin Passwort setzen.
- Texte: „Das aktuelle Passwort bleibt als Fallback gültig“ statt „wird ungültig“.

**<code>frontend/src/views/settings/Profile.vue</code>**

- Passwortformular für <code>hasSecurityKeys</code> ausblenden; stattdessen Link/Hinweis auf den Fallback-Bereich in den Sicherheitsschlüsseln. Normale Nutzer ohne Schlüssel behalten das Formular.

**<code>frontend/src/views/settings/User.vue</code>**

- Schlüsselverwaltung an <code>hasSecurityKeys</code> knüpfen.
- Beim Entfernen des letzten Schlüssels neues Passwort nur für <code>keyOnly</code> (Legacy) verlangen; bei Fallback direkt entfernen.
- Fallback-Status anzeigen („Passwort-Fallback eingerichtet“ / „kein Fallback“).

**<code>frontend/src/utils/auth.ts</code>**

- Keine strukturelle Änderung; <code>login</code> bleibt für die Passwortstufe.

**<code>frontend/src/utils/constants.ts</code>**

- Keine Änderung; <code>securityKeysEnabled</code> bleibt der Bootstrap-Schalter.

### 6.3 i18n (en/de)

Neu bzw. geändert in <code>frontend/src/i18n/en.json</code> und <code>de.json</code> (Fallback bleibt Englisch):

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
- <code>securityKeys.replacesPassword</code> ändern: „Your current password stays valid as a fallback. Use a strong, unique password.“ / „Dein aktuelles Passwort bleibt als Fallback gültig. Verwende ein starkes, einzigartiges Passwort.“

### 6.4 Tests

**Go**

- <code>http/webauthn_test.go</code>:
  - <code>TestWebAuthnLoginMethodLookup</code>: unbekannt → password; ohne Schlüssel → password; mit Schlüssel → securityKey; Legacy → securityKey.
  - <code>TestWebAuthnLoginMethodDoesNotIssueChallenge</code>: Cache bleibt leer, keine Cookies, nur <code>method</code> im Body.
  - <code>TestWebAuthnLoginMethodInputAndOrigin</code>: 400/403/404, <code>Cache-Control</code>.
  - <code>TestWebAuthnLoginMethodRateLimit</code>: 429 nach Limit; unterschiedliche IPs getrennt.
  - <code>TestWebAuthnLoginStartForFallbackAccount</code>: <code>KeyOnly=false</code>, <code>HasSecurityKeys=true</code> → Start 200.
  - <code>TestWebAuthnPasswordFallbackLogin</code>: Passwort nach Enrollment 200; falsches Passwort 403.
  - <code>TestWebAuthnLegacyKeyOnlyRejectsPassword</code>: Legacy 403.
  - <code>TestWebAuthnSetFallbackPassword</code>: Proof nötig; Passwort gesetzt; Epoch erhöht; Login danach möglich; Schlüssel bleiben.
  - <code>TestWebAuthnRemoveLastKeyWithFallback</code>: ohne neues Passwort 204; Legacy verlangt neues Passwort.
  - <code>TestWebAuthnSensitiveOperationsRequireKeyProof</code>: Fallback-Passwort autorisiert keine Schlüssel-/Kontoänderung; Proof schon.
- <code>auth/json_test.go</code>: <code>TestJSONAuthPasswordPolicy</code> für „Schlüssel + Fallback erlaubt“ und „Legacy KeyOnly abgelehnt“.
- <code>http/auth_test.go</code>: <code>TestKeyEnrollmentRevokesSession</code> anpassen: Session wird weiterhin invalidiert; Passwort-Login mit altem Passwort ist bei Fallback wieder möglich; Legacy bleibt gesperrt.
- <code>storage/bolt/user_security_test.go</code>: Enrollment behält Passwort, <code>PasswordFallback=true</code>, <code>HasSecurityKeys=true</code>, <code>KeyOnly=false</code>; Legacy-Hydration; letzter Schlüssel; Fallback setzen.
- <code>cmd/webauthn_test.go</code>: Recovery für jedes Konto mit Schlüsseln; Import-/Export-Guards nutzen <code>HasSecurityKeys</code>.
- Race: <code>go test -race ./http ./auth ./storage/bolt ./sessions</code>.

**Frontend**

- <code>frontend/src/api/__tests__/securityKeys.test.ts</code>: <code>method</code> URL/Body; <code>startLogin</code>/<code>finishLogin</code>; kein Token vor Finish; Fehlerstatus wird propagiert.
- <code>frontend/src/utils/__tests__/loginFlow.test.ts</code>: Übergänge, kein Passwort im Key-Zustand, Benutzername bleibt, Retry, Methodenfehler, Unsupported.
- <code>frontend/src/utils/webauthn.spec.ts</code> erweitern: Abbruch/Timeout, fehlende APIs, keine Finish-Aufrufe bei Abbruch.
- Optional, falls <code>@vue/test-utils</code> bewusst ergänzt wird: <code>Login.spec.ts</code> mit gemockten APIs. Empfehlung: zuerst der reine Zustandsautomat, keine neue Testabhängigkeit.

### 6.5 Doku

- <code>docs/authentication.md</code>: Abschnitt „Passwordless security keys“ umschreiben auf „Security-key-first login with password fallback“; Ablauf, Link, Konfiguration, Fallback, Legacy-Migration, Recovery, „old password stops working“ korrigieren.
- <code>docs/deployment.md</code>: Recovery-Befehle und Fallback-Hinweis aktualisieren.
- <code>docs/security-status.md</code>: Restrisiko Methoden-Enumeration und Fallback-Abschwächung ergänzen; Release-Gate unverändert.
- <code>docs/superpowers/specs/2026-11-26-webauthn-login-design.md</code>: Kopfnotiz „Superseded in part“ mit Verweis auf die neue Entscheidung; die historische Aussage „no password-only fallback“ nicht löschen, sondern als abgelöst markieren.
- Neue Spec <code>docs/superpowers/specs/2026-12-01-security-key-first-login-design.md</code> mit Entscheidungen, API, Threat Model, Legacy-Migration.
- Neuer Implementierungsplan <code>docs/superpowers/plans/2026-12-01-security-key-first-login.md</code> (dieser Plan, bei Umsetzung).
- <code>CHANGELOG.md</code>: Eintrag unter „Unreleased“.
- CLI-Doku nur anpassen, wenn sich Hilfetexte ändern; <code>users recover-password</code> bleibt inhaltlich gleich.

## 7. Alternativen

### 7.1 loginStart direkt als Check verwenden

Man könnte auf den neuen Endpunkt verzichten und nach der Benutzername-Eingabe direkt <code>login/start</code> aufrufen:

- 200 → Schlüssel-Flow startet.
- 403 → Passwortstufe.

Vorteile: kein neuer Endpunkt, keine neue Oracle-Fläche, eine Anfrage weniger. Nachteile:

- Bei aktivem Captcha wird der einmalige Token durch den fehlgeschlagenen Start verbraucht; die Passwortanmeldung scheitert danach. Eine Umstellung der Prüfreihenfolge erzeugt ein Timing-/Oracle-Problem.
- 403 vermischt „kein Schlüssel“, „unbekannt“, „Captcha ungültig“, „Origin falsch“ und „Rate-Limit“; die UI kann nicht sauber reagieren.
- Für Passwort-Konten wird bei jedem Login eine sinnlose Challenge-Pfad-Anfrage erzeugt und im Fehlerlog als 403 geführt.
- Kein getrenntes Rate-Limit für Lookups.

Deshalb wird der neue Endpunkt empfohlen. Wenn die Oracle-Fläche absolut minimiert werden soll, ist die bessere Alternative nicht „loginStart als Check“, sondern Passkeys/Conditional UI (7.2).

### 7.2 Passkeys mit Autofill/Conditional UI (später)

Das ist die moderne, benutzername-lose Variante:

- Registrierung mit <code>residentKey: required</code> (discoverable credential) und einem stabilen User-Handle.
- Login mit <code>navigator.credentials.get({ publicKey: { challenge, rpId, userVerification }, mediation: "conditional" })</code>; der Browser bietet Passkeys im Autofill an. <code>allowCredentials</code> bleibt leer.
- Der Server braucht einen Index Credential-ID → Benutzer, weil kein Benutzername mehr gesendet wird.
- Vorteile: kein Methoden-Lookup, kein Enrollment-Oracle, bessere UX, phishing-resistenter.
- Kosten: bestehende nicht-discoverable Schlüssel können nicht für Username-less Login verwendet werden und müssen neu registriert werden; neue Persistenz/Index; Conditional-UI-/Browser-Support; Datenschutz des User-Handles; Fallback- und Recovery-UI müssen trotzdem bleiben.

Entscheidung: **nicht jetzt**. Der aktuelle Plan bleibt bei <code>residentKey: discouraged</code> und Benutzername-first. Die neue Methoden-API ist so geschnitten, dass ein späterer Passkey-Flow den Endpunkt ablösen kann, ohne die Kontologik erneut zu ändern.

### 7.3 Schlüssel-only ohne Passwort-Fallback beibehalten

Das wäre die heutige Architektur und die sicherste Variante gegen Passwort-Leaks. Sie ist durch Entscheidung 1 abgelehnt. Der Preis wäre: verlorener Schlüssel = Aussperrung bis Admin/CLI, und der gewünschte Link „Passwort verwenden“ wäre eine Lüge. Nicht umsetzen.

### 7.4 Passwort + Schlüssel als echte Zwei-Faktor-Anmeldung

Das wäre eine andere Produktentscheidung: immer Passwort **und** Schlüssel. Sie ist nicht gewünscht (der Nutzer will keine Passworteingabe sehen) und würde den Login verlangsamen. Nicht Teil dieses Plans.

## 8. Offene Entscheidungen (kurz, mit Empfehlung)

Die beiden Nutzerentscheidungen sind gesetzt. Für die Umsetzung bleiben diese Punkte:

1. **Legacy-Migration:** Kein automatisches Wiederbeleben des alten Passworts aus <code>RetiredHash</code>. Bestehende Key-Only-Konten richten nach einer erfolgreichen Schlüsselanmeldung ein neues Fallback-Passwort ein (oder ein Admin/CLI setzt es). **Empfehlung: so umsetzen.** Automatisches Wiederbeleben würde dokumentierte „old password stops working“-Zusagen brechen und möglicherweise kompromittierte Altpasswörter reaktivieren.
2. **API-Form:** <code>POST /api/webauthn/login/method</code> mit <code>{"method":"securityKey"|"password"}</code>. **Empfehlung: so umsetzen.** Klar, testbar, getrennt von der Challenge.
3. **Rate-Limits:** 10/Minute IP + 20/Minute Benutzername für den Methoden-Check; 10/Minute IP + 20/Minute Benutzername für Passwort-Login auf WebAuthn-Instanzen; 8 offene Login-Challenges pro Konto. **Empfehlung: so umsetzen**, Werte nach Lasttest justierbar.
4. **Captcha auf dem Methoden-Check:** Nicht serverseitig verbrauchen; die UI verlangt es vor Stufe 1, wenn konfiguriert; Schutz über Rate-Limits. **Empfehlung: so umsetzen.** Ein Verbrauch würde die folgende Passwortanmeldung brechen.

## 9. Umsetzungsreihenfolge (klein und testbar)

1. **Kontomodell und Persistenz**
   <code>users/users.go</code>, <code>users/security_keys.go</code>, <code>storage/bolt/users.go</code>, <code>storage/bolt/user_security.go</code>; Tests <code>storage/bolt/user_security_test.go</code> und <code>auth/json_test.go</code> zuerst rot, dann grün. Commit: <code>feat(auth): keep password as fallback for security-key accounts</code>.

2. **Auth- und Schritt-Up-Pfade**
   <code>http/webauthn.go</code> (<code>loginStart</code>, <code>assertion</code>, <code>verifyStart</code>, <code>fresh</code>, <code>registerStart</code>, <code>remove</code>), <code>http/users.go</code>, <code>http/auth.go</code>; Tests <code>TestWebAuthnLoginStartForFallbackAccount</code>, <code>TestWebAuthnSensitiveOperationsRequireKeyProof</code>, <code>TestWebAuthnRemoveLastKeyWithFallback</code>, <code>TestKeyEnrollmentRevokesSession</code>. Commit: <code>feat(auth): allow key-first accounts to keep a fallback password</code>.

3. **Fallback-Passwort-Endpunkt**
   <code>http/webauthn.go:setFallbackPassword</code>, Route in <code>http/http.go</code>, Aktion <code>set-fallback-password</code>; Test <code>TestWebAuthnSetFallbackPassword</code>. Commit: <code>feat(auth): set fallback passwords with a fresh key proof</code>.

4. **Methoden-Endpunkt und Limits**
   <code>http/webauthn.go:loginMethod</code>, <code>http/webauthn_challenges.go:allowLookup/allowLogin</code>, Route; Tests <code>TestWebAuthnLoginMethod*</code>. Commit: <code>feat(auth): expose a rate-limited login method lookup</code>.

5. **Frontend-API, Zustandsautomat und Login**
   <code>frontend/src/api/securityKeys.ts</code>, <code>frontend/src/utils/loginFlow.ts</code>, <code>frontend/src/views/Login.vue</code>, <code>frontend/src/types/user.d.ts</code>, i18n; Tests <code>securityKeys.test.ts</code>, <code>loginFlow.test.ts</code>, <code>webauthn.spec.ts</code>. Commit: <code>feat(frontend): sign in with a security key first</code>.

6. **Einstellungen, Admin und CLI**
   <code>SecurityKeys.vue</code>, <code>Profile.vue</code>, <code>User.vue</code>, <code>cmd/webauthn.go</code>, <code>cmd/users_update.go</code>, <code>cmd/users_recover_password.go</code>; Tests ergänzen. Commit: <code>feat(settings): manage fallback passwords and key-only legacy accounts</code>.

7. **Doku, E2E, Release-Gate**
   <code>docs/authentication.md</code>, <code>docs/deployment.md</code>, <code>docs/security-status.md</code>, Spec/Plan, <code>tests/e2e/security_key.py</code>; vollständige Checks. Commit: <code>docs(auth): document security-key-first login and recovery</code>.

## 10. Abnahmekriterien

- Go: <code>go build ./...</code>, <code>go vet ./...</code>, <code>go test ./...</code>, <code>go test -race ./http ./auth ./storage/bolt ./sessions</code>.
- Frontend: <code>pnpm test</code>, <code>pnpm run typecheck</code>, <code>pnpm run lint</code>, <code>pnpm run build</code>.
- E2E mit virtuellem FIDO2-Authenticator:
  - Benutzername → Schlüsselstufe, **kein Passwortfeld im DOM**.
  - Schlüssel-Login erfolgreich; Abbruch zeigt Retry + „Passwort verwenden“.
  - „Passwort verwenden“ öffnet die Passwortstufe; Fallback-Passwort funktioniert für ein Konto mit Fallback.
  - Legacy-Konto ohne Fallback zeigt die spezifische Meldung, nicht „wrong credentials“.
  - Browser ohne WebAuthn zeigt die Unsupported-Meldung plus Passwort-Link.
  - Signup bleibt unverändert; Captcha wird nicht doppelt verbraucht.
  - Redirect nach Login und Logout-Grund bleiben erhalten.
- Doku beschreibt den neuen Flow, die Fallback-Entscheidung, die Legacy-Migration und die Recovery-Wege.
- Kein Passwort, kein Proof, kein Schlüsselmaterial in Logs, JWTs oder generischen User-Payloads.
