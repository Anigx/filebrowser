"""Exercise a disposable File Browser with Chromium's virtual FIDO2 authenticator."""

import json
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import pty
import secrets
import shutil
import socket
import subprocess
import tempfile
from threading import Thread
import time
from urllib.parse import parse_qs
import urllib.request

from playwright.sync_api import expect, sync_playwright


AUTHENTICATOR = {
    "protocol": "ctap2",
    "transport": "usb",
    "hasResidentKey": True,
    "hasUserVerification": True,
    "isUserVerified": True,
    "automaticPresenceSimulation": True,
}


class FixtureCaptcha(BaseHTTPRequestHandler):
    """Local, single-use verification with a deterministic browser interaction."""

    def log_message(self, *_):
        pass

    def reply(self, content_type, payload):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        assert self.path.startswith("/recaptcha/api.js?")
        self.reply("text/javascript", b"""
            let token = "";
            window.grecaptcha = {
                ready: (callback) => callback(),
                render: (id) => {
                    const button = document.createElement("button");
                    button.type = "button";
                    button.textContent = "Solve fixture CAPTCHA";
                    button.onclick = () => { token = crypto.randomUUID(); };
                    document.getElementById(id).appendChild(button);
                    return 0;
                },
                getResponse: () => token,
                reset: () => { token = ""; },
            };
        """)

    def do_POST(self):
        assert self.path == "/recaptcha/api/siteverify"
        data = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        token = data.get("response", [""])[0]
        success = bool(token) and token not in self.server.tokens
        self.server.tokens.append(token)
        self.reply("application/json", json.dumps({"success": success}).encode())


def install_key(page):
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    key = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": AUTHENTICATOR})["authenticatorId"]
    return cdp, key


def begin_login(page, base, name=None, query=""):
    page.goto(base + "/login" + query)
    expect(page.locator("input[type=password]")).to_have_count(0)
    field = page.get_by_placeholder("Username", exact=True)
    if name is None:
        expect(field).to_have_value("")
    else:
        field.fill(name)


def fill_username(page, name):
    page.get_by_placeholder("Username", exact=True).fill(name)


def choose_key_login(page):
    # Usernameless: the username field must stay empty for the key ceremony.
    expect(page.get_by_placeholder("Username", exact=True)).to_have_value("")
    page.get_by_role("button", name="Sign in with a security key", exact=True).click()


def choose_key_login_with_enter(page):
    # Enter must reach the key flow although the form's username is empty.
    field = page.get_by_placeholder("Username", exact=True)
    expect(field).to_have_value("")
    field.press("Enter")


def choose_password_login(page):
    page.get_by_role("button", name="Use password", exact=True).click()


def submit_password(page, password):
    expect(page.get_by_placeholder("Username", exact=True)).to_have_attribute("readonly", "")
    page.locator("input[type=password]").fill(password)
    page.get_by_role("button", name="Login", exact=True).click()


def add_key(page, base, name, password=None):
    page.goto(base + "/settings/profile")
    section = page.locator("section").filter(has=page.get_by_role("heading", name="Security keys"))
    section.get_by_label("Key name").fill(name)
    if password is not None:
        section.get_by_label("Your Current Password", exact=True).fill(password)
    section.get_by_role("button", name="Register a security key").click()
    expect(page.get_by_placeholder("Username", exact=True)).to_be_visible(timeout=15000)


def password_token(page, base, username, password):
    response = page.request.post(base + "/api/login", data={"username": username, "password": password})
    assert response.ok, f"Password login returned {response.status}"
    return response.text()


def key_proof(page, token, action, target):
    return page.evaluate("""
        async ({ token, action, targetID }) => {
            const post = async (path, body) => {
                const res = await fetch(window.FileBrowser.BaseURL + "/api/webauthn/" + path, {
                    method: "POST",
                    headers: { "Content-Type": "application/json", "X-Auth": token },
                    body: JSON.stringify(body),
                });
                if (!res.ok) throw new Error(`${path}: ${res.status}`);
                return res.json();
            };
            const { id, publicKey } = await post("verify/start", { action, targetID });
            const options = PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
            const credential = await navigator.credentials.get({ publicKey: options });
            return (await post("verify/finish", { id, credential: credential.toJSON() })).proof;
        }
    """, {"token": token, "action": action, "targetID": target})


def check_settings_proof_timeouts(admin, form, signup):
    admin.clock.install()
    requests = []
    def record(request):
        if "/api/webauthn/verify/start" in request.url or (
                request.method == "PUT" and request.url.endswith("/api/settings")):
            requests.append(request)

    admin.on("request", record)
    submit = form.get_by_role("button", name="Update", exact=True)
    try:
        for phase in ("start", "finish"):
            requests.clear()
            held = []
            pattern = f"**/api/webauthn/verify/{phase}"
            admin.route(pattern, lambda route: held.append(route))
            with admin.expect_request(pattern):
                submit.click()
            expect(submit).to_be_disabled()
            # Dispatch another form submission directly to exercise the handler
            # guard as well as the disabled buttons.
            form.dispatch_event("submit", {"cancelable": True, "bubbles": True})
            admin.clock.fast_forward(8_500)
            expect(admin.get_by_text("Security-key request timed out", exact=True).last).to_be_visible()
            expect(submit).to_be_enabled()
            expect(signup).to_be_checked()
            assert len(held) == 1
            held.pop().fulfill(json={"id": "late", "publicKey": {}, "proof": "late-proof"})
            admin.unroute(pattern)
            assert len(requests) == 1
            assert requests[0].url.endswith("/verify/start")
    finally:
        admin.remove_listener("request", record)


def check_admin_proofs(admin, base, admin_password, operator_password, new_password):
    """Issue real assertions, then test each protection through the public router."""
    token = password_token(admin, base, "fixture-admin", admin_password)
    admin.evaluate("(token) => localStorage.setItem('jwt', token)", token)
    admin.goto(base + "/settings/global")
    form = admin.locator("form").filter(has=admin.get_by_role("heading", name="Global Settings"))
    signup = form.get_by_role("checkbox").first
    expect(signup).not_to_be_checked()
    token = admin.evaluate("localStorage.getItem('jwt')")

    def update_settings(payload, auth_token=token):
        return admin.request.put(base + "/api/settings", headers={"X-Auth": auth_token}, data=payload)

    def fallback(target, proof, auth_token):
        response = admin.request.post(base + f"/api/webauthn/users/{target}/fallback-password",
                                      headers={"X-Auth": auth_token},
                                      data={"newPassword": new_password, "proof": proof})
        return response.status

    current = admin.request.get(base + "/api/settings", headers={"X-Auth": token}).json()
    changed = {**current, "signup": True}
    assert update_settings(changed).status == 403
    proof = key_proof(admin, token, "set-fallback-password", 2)
    assert update_settings({**changed, "proof": proof}).status == 403

    # The fallback JWT can read settings, but only the UI's real key ceremony
    # authorizes saving even a whole-object settings form.
    signup.check()
    check_settings_proof_timeouts(admin, form, signup)
    assert not admin.request.get(base + "/api/settings", headers={"X-Auth": token}).json()["signup"]
    with admin.expect_response(lambda res: res.url == base + "/api/settings" and res.request.method == "PUT") as saved:
        form.get_by_role("button", name="Update", exact=True).click()
    assert saved.value.status == 200
    assert admin.request.get(base + "/api/settings", headers={"X-Auth": token}).json()["signup"]
    assert update_settings({**current, "proof": saved.value.request.post_data_json["proof"]}).status == 403

    other_session = password_token(admin, base, "fixture-admin", admin_password)
    assert fallback(2, proof, other_session) == 403
    assert fallback(1, proof, token) == 403
    operator = password_token(admin, base, "fixture-operator", operator_password)

    def edit_admin(fields, data):
        return admin.request.put(base + "/api/users/1", headers={"X-Auth": operator}, data={
            "what": "user", "which": fields, "current_password": operator_password,
            "data": {"id": 1, **data},
        })

    assert edit_admin(["lockPassword"], {"lockPassword": True}).ok
    locked_session = password_token(admin, base, "fixture-admin", admin_password)
    locked_proof = key_proof(admin, locked_session, "set-fallback-password", 1)
    assert fallback(1, locked_proof, locked_session) == 403

    proof = key_proof(admin, locked_session, "set-fallback-password", 2)
    permissions = admin.request.get(base + "/api/users/1", headers={"X-Auth": operator}).json()["perm"]
    assert edit_admin(["perm"], {"perm": {**permissions, "admin": False}}).ok
    assert fallback(2, proof, locked_session) == 401
    demoted_session = password_token(admin, base, "fixture-admin", admin_password)
    assert fallback(2, proof, demoted_session) == 403
    assert edit_admin(["perm", "lockPassword"], {"perm": permissions, "lockPassword": False}).ok
    admin.evaluate("localStorage.removeItem('jwt')")


def check_hanging_requests(browser, base, password):
    page = browser.new_page(locale="en-US")
    try:
        page.clock.install()
        intercepted = []
        pattern = "**/api/webauthn/login/start"
        page.route(pattern, lambda route: intercepted.append(route))
        begin_login(page, base)
        with page.expect_request(pattern):
            choose_key_login(page)
        expect(page.locator("input[type=password]")).to_have_count(0)
        page.clock.fast_forward(8_500)
        error = "Could not start security-key sign-in"
        expect(page.get_by_role("alert")).to_contain_text(error)
        assert len(intercepted) == 1
        intercepted.pop().fulfill(json={"id": "late", "publicKey": {"challenge": "AQ"}})
        expect(page.get_by_role("alert")).to_contain_text(error)
        expect(page.get_by_role("button", name="Try again")).to_be_enabled()
        fill_username(page, "fixture-user")
        choose_password_login(page)
        submit_password(page, password)
        expect(page.get_by_role("alert")).to_contain_text("Wrong credentials")
    finally:
        page.close()


def check_late_login_token(user, base, password):
    user.clock.install()
    pattern = "**/api/webauthn/login/finish"
    held = []
    user.route(pattern, lambda route: held.append(route))
    begin_login(user, base)
    with user.expect_request(pattern):
        choose_key_login(user)
    expect(user.get_by_text("Waiting for confirmation…", exact=True)).to_be_visible()
    assert len(held) == 1
    route = held.pop()
    response = route.fetch()
    assert response.ok
    user.clock.fast_forward(8_500)
    expect(user.get_by_role("alert")).to_contain_text("Sign-in failed. Try again or use your password.")
    route.fulfill(response=response)
    user.unroute(pattern)
    expect(user.get_by_role("button", name="Try again")).to_be_enabled()
    assert not user.evaluate("localStorage.getItem('jwt')")
    fill_username(user, "fixture-user")
    choose_password_login(user)
    submit_password(user, password)
    expect(user.get_by_role("alert")).to_contain_text("Wrong credentials")


def occupy_login_slots(port, prefix, username):
    # Different loopback source from the browser, even though both connect
    # to the same disposable local server.
    other_peer = HTTPConnection("127.0.0.1", port, source_address=("127.0.0.2", 0), timeout=5)
    try:
        for _ in range(8):
            other_peer.request("POST", prefix + "/api/webauthn/login/start",
                               body=json.dumps({"username": username}),
                               headers={"Content-Type": "application/json"})
            response = other_peer.getresponse()
            assert response.status == 200, f"Ceremony start returned {response.status}"
            response.read()
    finally:
        other_peer.close()


def wait_for_health(url, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("Disposable File Browser exited")
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Disposable File Browser did not start")


def run():
    binary = str(Path(os.environ["QA_FILEBROWSER_BIN"]).resolve(strict=True))
    old_binary = os.environ.get("QA_LEGACY_FILEBROWSER_BIN")
    if old_binary:
        old_binary = str(Path(old_binary).resolve(strict=True))
    admin_password, user_password, new_password, operator_password = (secrets.token_urlsafe(24) for _ in range(4))
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        root = tmp / "files"
        root.mkdir()
        (root / "test.txt").write_text("virtual key acceptance")
        (root / "redirect").mkdir()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        origin = f"http://localhost:{port}"
        prefix = os.environ.get("QA_BASE_PATH", "/qa").rstrip("/")
        base = origin + prefix
        database = str(tmp / "db")
        opt = [binary, "--database", database]

        def cli(*args):
            # These generated fixture credentials are not real user passwords.
            result = subprocess.run([*opt, *args], cwd=tmp, capture_output=True, check=False)
            if result.returncode:
                raise RuntimeError(f"Fixture command failed: {args[:2]}")

        def recover_password(name, password):
            # users recover-password reads the new password from a terminal.
            master, slave = pty.openpty()
            proc = subprocess.Popen(
                [*opt, "users", "recover-password", name], cwd=tmp,
                stdin=slave, stdout=slave, stderr=slave, close_fds=True)
            os.close(slave)
            output = b""

            def read_until(marker):
                nonlocal output
                while marker not in output:
                    chunk = os.read(master, 1024)
                    if not chunk:
                        raise RuntimeError(f"Recovery command ended before {marker!r}")
                    output += chunk

            try:
                read_until(b"New password:")
                os.write(master, password.encode() + b"\n")
                read_until(b"Confirm new password:")
                os.write(master, password.encode() + b"\n")
                proc.wait(timeout=10)
            finally:
                os.close(master)
            if proc.returncode:
                raise RuntimeError("Recovery command failed")

        cli("config", "init")
        cli("users", "add", "--perm.admin", "--", "fixture-admin", admin_password)
        cli("users", "add", "--", "fixture-user", user_password)
        if old_binary:
            cli("users", "add", "--", "fixture-legacy", user_password)
        cli("users", "add", "--perm.admin", "--", "fixture-operator", operator_password)

        def start(*, configure_origin=False, executable=binary):
            env = os.environ.copy()
            if configure_origin and not env.get("QA_WEBAUTHN_BASELINE"):
                env["FB_WEBAUTHN_ORIGIN"] = origin
            else:
                env.pop("FB_WEBAUTHN_ORIGIN", None)
            proc = subprocess.Popen([executable, *opt[1:], "--root", str(root), "--address", "127.0.0.1",
                                     "--port", str(port), "--baseURL", prefix],
                                    cwd=tmp, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                wait_for_health(base + "/health", proc)
            except BaseException:
                if proc.poll() is None:
                    stop(proc)
                raise
            return proc

        def stop(proc):
            proc.terminate()
            proc.wait(timeout=10)

        process = start(configure_origin=True, executable=old_binary or binary)
        try:
            with sync_playwright() as playwright:
                browser_path = os.environ.get("QA_CHROMIUM")
                kwargs = {"executable_path": browser_path} if browser_path else {}
                browser = playwright.chromium.launch(**kwargs)
                try:
                    def login(page, name, password=None):
                        if password is None:
                            # Usernameless: the key flow needs no username.
                            begin_login(page, base)
                            choose_key_login(page)
                        else:
                            begin_login(page, base, name)
                            choose_password_login(page)
                            submit_password(page, password)
                        page.wait_for_url("**/files/**")

                    if old_binary:
                        legacy = browser.new_page(locale="en-US")
                        install_key(legacy)
                        legacy.goto(base + "/login")
                        legacy.get_by_placeholder("Username", exact=True).fill("fixture-legacy")
                        legacy.locator("input[type=password]").fill(user_password)
                        legacy.get_by_role("button", name="Login", exact=True).click()
                        legacy.wait_for_url("**/files/**")
                        add_key(legacy, base, "Legacy key", user_password)
                        stop(process)
                        process = start()

                        # The old key is not discoverable and no longer works.
                        begin_login(legacy, base, "fixture-legacy")
                        choose_password_login(legacy)
                        submit_password(legacy, user_password)
                        expect(legacy.get_by_role("alert")).to_contain_text("Wrong credentials")

                        # Rescue the key-only account offline, then enroll a
                        # discoverable replacement key and use it.
                        stop(process)
                        recover_password("fixture-legacy", new_password)
                        process = start()
                        begin_login(legacy, base, "fixture-legacy")
                        choose_password_login(legacy)
                        submit_password(legacy, new_password)
                        legacy.wait_for_url("**/files/**")
                        legacy.goto(base + "/settings/profile")
                        expect(legacy.get_by_text("No security keys are registered.", exact=False)).to_be_visible()
                        add_key(legacy, base, "Replacement key", new_password)
                        legacy.evaluate("localStorage.removeItem('jwt')")
                        begin_login(legacy, base)
                        choose_key_login(legacy)
                        legacy.wait_for_url("**/files/**")
                        legacy.close()

                    user = browser.new_page(locale="en-US")
                    admin = browser.new_page(locale="en-US")
                    cdp, primary = install_key(user)
                    login(user, "fixture-user", user_password)
                    user.goto(base + "/settings/profile")
                    expect(user.get_by_text("Registering your first security key disables password sign-in", exact=False)).to_be_visible()
                    with user.expect_response("**/api/webauthn/register/start") as registration:
                        add_key(user, base, "Primary key", user_password)
                    assert registration.value.json()["requireSecurityKey"] is True
                    password_body = {"username": "fixture-user", "password": user_password}
                    assert user.request.post(base + "/api/login", data=password_body).status == 403

                    # Usernameless keyboard sign-in: Enter with an empty
                    # username must start the key ceremony just like the click.
                    user.evaluate("localStorage.removeItem('jwt')")
                    begin_login(user, base)
                    choose_key_login_with_enter(user)
                    user.wait_for_url("**/files/**")
                    user.evaluate("localStorage.removeItem('jwt')")

                    canceled = browser.new_page(locale="en-US")
                    canceled.add_init_script("""
                        navigator.credentials.get = () =>
                            Promise.reject(new DOMException("Canceled fixture", "NotAllowedError"));
                    """)
                    canceled.route("**/api/webauthn/login/method", lambda route: route.abort())
                    begin_login(canceled, base)
                    with canceled.expect_response("**/api/webauthn/login/start") as start_response:
                        choose_key_login(canceled)
                    first = start_response.value.json()["id"]
                    expect(canceled.locator("input[type=password]")).to_have_count(0)
                    expect(canceled.get_by_role("alert")).to_contain_text("canceled or timed out")
                    retry = canceled.get_by_role("button", name="Try again")
                    with canceled.expect_response("**/api/webauthn/login/start") as retry_response:
                        retry.click()
                    assert retry_response.value.json()["id"] != first
                    expect(canceled.get_by_role("alert")).to_contain_text("canceled or timed out")
                    fill_username(canceled, "fixture-user")
                    choose_password_login(canceled)
                    submit_password(canceled, user_password)
                    expect(canceled.get_by_role("alert")).to_contain_text("Wrong credentials")
                    canceled.close()

                    unsupported = browser.new_page(locale="en-US")
                    unsupported.add_init_script("window.PublicKeyCredential = undefined;")
                    unsupported.goto(base + "/login")
                    expect(unsupported.get_by_text("This browser does not support security keys", exact=False)).to_be_visible()
                    expect(unsupported.get_by_role("button", name="Sign in with a security key")).to_have_count(0)
                    unsupported.get_by_placeholder("Username", exact=True).fill("fixture-user")
                    unsupported.get_by_placeholder("Password", exact=True).fill(user_password)
                    unsupported.get_by_role("button", name="Login", exact=True).click()
                    expect(unsupported.get_by_role("alert")).to_contain_text("Wrong credentials")
                    unsupported.close()

                    check_hanging_requests(browser, base, user_password)
                    check_late_login_token(user, base, user_password)

                    begin_login(user, base, query="?redirect=/files/redirect/&logout-reason=inactivity")
                    expect(user.get_by_text("You have been logged out due to inactivity.")).to_be_visible()
                    user.route("**/api/webauthn/login/method", lambda route: route.abort())
                    choose_key_login(user)
                    user.wait_for_url(base + "/files/redirect/")

                    # The first key confirms backup enrollment. Swap devices before
                    # the new registration options reach navigator.credentials.create.
                    def use_backup(route):
                        cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": primary})
                        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": AUTHENTICATOR})
                        route.continue_()

                    user.route("**/api/webauthn/register/start", use_backup)
                    add_key(user, base, "Backup key")
                    user.unroute("**/api/webauthn/register/start", use_backup)
                    stop(process)
                    # Cold-copy the database to a new file and open only the copy.
                    restored = str(tmp / "restored.db")
                    shutil.copyfile(database, restored)
                    opt[-1] = restored
                    process = start()
                    login(user, "fixture-user")
                    user.goto(base + "/settings/profile")
                    expect(user.get_by_role("listitem").filter(has_text="Primary key")).to_be_visible()
                    expect(user.get_by_role("listitem").filter(has_text="Backup key")).to_be_visible()

                    login(admin, "fixture-admin", admin_password)
                    admin_token = admin.evaluate("localStorage.getItem('jwt')")
                    lock = admin.request.put(base + "/api/users/2", headers={"X-Auth": admin_token}, data={
                        "what": "user", "which": ["lockPassword"], "current_password": admin_password,
                        "data": {"id": 2, "lockPassword": True},
                    })
                    assert lock.ok
                    admin.goto(base + "/settings/users/2")
                    expect(admin.locator("#password")).to_have_count(0)
                    row = admin.get_by_role("listitem").filter(has_text="Primary key")
                    row.get_by_role("button", name="Remove key").click()
                    admin.get_by_label("Your Current Password", exact=True).fill(admin_password)
                    admin.locator("section").get_by_role("button", name="Remove key", exact=True).last.click()
                    expect(row).to_have_count(0)
                    assert user.request.post(base + "/api/login", data=password_body).status == 403

                    install_key(admin)
                    add_key(admin, base, "Admin key", admin_password)
                    login(admin, "fixture-admin")
                    admin.goto(base + "/settings/profile")
                    admin.get_by_role("button", name="Allow password sign-in").click()
                    admin.wait_for_url("**/login")
                    check_admin_proofs(admin, base, admin_password, operator_password, new_password)
                    login(admin, "fixture-admin")
                    user.evaluate("localStorage.removeItem('jwt')")
                    login(user, "fixture-user")
                    stale_token = user.evaluate("localStorage.getItem('jwt')")
                    admin.goto(base + "/settings/users/2")
                    admin.get_by_role("button", name="Allow password sign-in").click()
                    expect(admin.get_by_text("This account can sign in with a security key or a password.")).to_be_visible()
                    assert user.request.get(base + "/api/users/2", headers={"X-Auth": stale_token}).status == 401
                    assert user.request.post(base + "/api/login", data=password_body).ok
                    admin.get_by_role("button", name="Require security key").click()
                    expect(admin.get_by_text("A security key is required to sign in.", exact=False)).to_be_visible()
                    assert user.request.post(base + "/api/login", data=password_body).status == 403
                    user.evaluate("localStorage.removeItem('jwt')")
                    login(user, "fixture-user")
                    stale_token = user.evaluate("localStorage.getItem('jwt')")
                    admin.get_by_role("button", name="Reset security keys").click()
                    reset = admin.locator("form").filter(has=admin.get_by_role("button", name="Remove all keys"))
                    expect(reset.locator("input[type=password]")).to_have_count(0)
                    reset.get_by_role("button", name="Remove all keys").click()
                    expect(admin.get_by_text("No security keys are registered.")).to_be_visible()
                    assert user.request.get(base + "/api/users/2", headers={"X-Auth": stale_token}).status == 401
                    assert user.request.post(base + "/api/login", data=password_body).ok

                    stop(process)
                    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureCaptcha) as captcha:
                        captcha.tokens = []
                        thread = Thread(target=captcha.serve_forever)
                        thread.start()
                        try:
                            cli("config", "set", "--signup", "--createUserDir", "--auth.method=json",
                                "--recaptcha.key=fixture", "--recaptcha.secret=fixture",
                                f"--recaptcha.host=http://127.0.0.1:{captcha.server_port}")
                            process = start()
                            captcha_page = browser.new_page(locale="en-US")
                            begin_login(captcha_page, base)
                            choose_key_login(captcha_page)
                            expect(captcha_page.get_by_role("alert")).to_contain_text("Complete the CAPTCHA")
                            fill_username(captcha_page, "fixture-user")
                            choose_password_login(captcha_page)
                            expect(captcha_page.locator("input[type=password]")).to_be_visible()
                            assert not captcha.tokens
                            captcha_page.get_by_role("button", name="Solve fixture CAPTCHA").click()
                            submit_password(captcha_page, user_password)
                            captcha_page.wait_for_url("**/files/**")

                            signup = browser.new_page(locale="en-US")
                            signup.route("**/api/webauthn/login/method", lambda route: route.abort())
                            signup.route("**/api/login", lambda route: route.fulfill(status=403), times=1)
                            signup.goto(base + "/login")
                            signup.get_by_role("button", name="Create an account").click()
                            signup.get_by_placeholder("Username", exact=True).fill("fixture-signup")
                            signup.get_by_placeholder("Password", exact=True).fill(new_password)
                            signup.get_by_placeholder("Password Confirmation", exact=True).fill(new_password)
                            signup.get_by_role("button", name="Solve fixture CAPTCHA").click()
                            with signup.expect_response("**/api/signup") as created:
                                signup.get_by_role("button", name="Signup", exact=True).click()
                            assert created.value.ok
                            expect(signup.get_by_role("alert")).to_contain_text("Wrong credentials")
                            expect(signup.get_by_placeholder("Password Confirmation", exact=True)).to_have_count(0)
                            signup.get_by_role("button", name="Solve fixture CAPTCHA").click()
                            submit_password(signup, new_password)
                            signup.wait_for_url("**/files/**")

                            # The admin still has a registered key and its virtual device.
                            admin.evaluate("localStorage.removeItem('jwt')")
                            begin_login(admin, base)
                            admin.get_by_role("button", name="Solve fixture CAPTCHA").click()
                            choose_key_login(admin)
                            admin.wait_for_url("**/files/**")
                            assert len(captcha.tokens) == len(set(captcha.tokens)) == 3
                        finally:
                            captcha.shutdown()
                            thread.join()
                    print(json.dumps({
                        "verified": "WebAuthn, fallback and proof scope, settings step-up, login and verify timeouts, "
                                    "cancellation/retry, unsupported browser, redirect, backup/restart, admin reset, "
                                    "signup retry, single-use CAPTCHA",
                        "legacyUpgrade": bool(old_binary),
                        "basePath": prefix or "/",
                    }))
                finally:
                    browser.close()
        finally:
            if process.poll() is None:
                stop(process)


if __name__ == "__main__":
    run()
