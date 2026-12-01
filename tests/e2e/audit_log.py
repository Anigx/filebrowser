"""Disposable end-to-end check for the admin audit log.

Starts an isolated File Browser instance with its own temp database and root,
performs real file operations, and inspects the Activity log in Chromium.
Never touches the compose deployment.
"""

import os
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BIN = os.environ.get("AUDIT_FILEBROWSER_BIN", "/tmp/opencode/filebrowser-audit")
CHROMIUM = os.environ.get("QA_CHROMIUM", "/usr/bin/chromium")
OUT = Path("/tmp/opencode")
MEMBER_PASSWORD = "MemberPw12345!"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def login(page, base, username, password):
    page.goto(base)
    page.get_by_placeholder("Username", exact=True).fill(username)
    page.get_by_placeholder("Password", exact=True).fill(password)
    page.get_by_role("button", name="Login", exact=True).click()
    page.locator("#upload-input").wait_for(state="attached", timeout=30000)


def main():
    work = Path(tempfile.mkdtemp(prefix="fb-audit-e2e-", dir="/tmp/opencode"))
    root = work / "root"
    root.mkdir()
    db = work / "filebrowser.db"
    log = work / "server.log"
    port = free_port()
    base = f"http://127.0.0.1:{port}"

    server = subprocess.Popen(
        [
            BIN,
            "--address",
            "127.0.0.1",
            "--port",
            str(port),
            "--root",
            str(root),
            "--database",
            str(db),
            "--log",
            "stdout",
        ],
        stdout=log.open("w"),
        stderr=subprocess.STDOUT,
    )

    try:
        password = None
        deadline = time.time() + 30
        while time.time() < deadline and server.poll() is None:
            text = log.read_text(errors="replace") if log.exists() else ""
            match = re.search(r"randomly generated password: (\S+)", text)
            if match:
                password = match.group(1)
                break
            time.sleep(0.2)
        if password is None:
            raise RuntimeError(f"server did not become ready:\n{log.read_text(errors='replace')}")
        assert password

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROMIUM, args=["--no-sandbox"])
            admin_context = browser.new_context(locale="en-US", viewport={"width": 1400, "height": 1000})
            admin_page = admin_context.new_page()
            login(admin_page, base, "admin", password)
            admin_token = admin_page.evaluate("localStorage.getItem('jwt')")
            assert admin_token

            # Create a real non-admin account through the admin API.
            response = admin_context.request.post(
                base + "/api/users",
                headers={"X-Auth": admin_token},
                data={
                    "what": "user",
                    "which": [],
                    "current_password": password,
                    "data": {
                        "username": "member",
                        "password": MEMBER_PASSWORD,
                        "scope": "/member",
                        "perm": {
                            "admin": False,
                            "execute": False,
                            "create": True,
                            "rename": True,
                            "modify": True,
                            "delete": True,
                            "share": True,
                            "download": True,
                        },
                    },
                },
            )
            assert response.status == 201, (response.status, response.text())

            headers = {"X-Auth": admin_token}
            upload_name = "e2e-upload.txt"
            response = admin_context.request.post(
                base + f"/api/resources/{upload_name}",
                headers=headers,
                data=b"audit e2e payload\n",
            )
            assert response.status == 200, (response.status, response.text())

            response = admin_context.request.post(
                base + "/api/resources/e2e-folder/",
                headers=headers,
                data=b"",
            )
            assert response.status == 200, (response.status, response.text())

            response = admin_context.request.get(base + f"/api/raw/{upload_name}", headers=headers)
            assert response.status == 200, (response.status, response.text())
            assert response.body() == b"audit e2e payload\n"

            response = admin_context.request.patch(
                base + f"/api/resources/{upload_name}?action=rename&destination=/e2e-renamed.txt",
                headers=headers,
            )
            assert response.status == 200, (response.status, response.text())

            # Public share downloads should be recorded with the share id.
            response = admin_context.request.post(
                base + "/api/share/e2e-renamed.txt",
                headers=headers,
                data=b"{}",
            )
            assert response.status == 200, (response.status, response.text())
            share_hash = response.json()["hash"]
            response = admin_context.request.get(base + f"/api/public/dl/{share_hash}")
            assert response.status == 200, (response.status, response.text())
            assert response.body() == b"audit e2e payload\n", response.body()

            # Give the asynchronous writer a moment, then verify the API itself.
            time.sleep(1)
            response = admin_context.request.get(
                base + "/api/audit?per_page=100", headers=headers
            )
            assert response.status == 200, (response.status, response.text())
            page_data = response.json()
            entries = page_data["entries"]
            actions = {entry["action"] for entry in entries}
            for action in ("login", "upload", "mkdir", "download", "rename"):
                assert action in actions, (action, actions)
            upload = next(
                entry
                for entry in entries
                if entry["action"] == "upload" and entry["path"] == "/e2e-upload.txt"
            )
            assert upload["ip"] == "127.0.0.1", upload
            assert upload["userId"] == 1, upload
            assert upload["username"] == "admin", upload
            assert upload["method"] == "POST", upload
            assert upload["size"] == len(b"audit e2e payload\n"), upload
            assert upload["requestPath"] == "/api/resources/e2e-upload.txt", upload
            assert "HeadlessChrome" in upload["userAgent"], upload
            rename = next(entry for entry in entries if entry["action"] == "rename")
            assert rename["path"] == "/e2e-upload.txt", rename
            assert rename["destination"] == "/e2e-renamed.txt", rename
            share_download = next(
                entry for entry in entries if entry.get("shareId") == share_hash
            )
            assert share_download["action"] == "download", share_download
            assert share_download["path"] == "/e2e-renamed.txt", share_download

            # Open the new tab from the left sidebar and inspect the rendered log.
            admin_page.get_by_role("button", name="Activity log", exact=True).click()
            admin_page.wait_for_url("**/audit")
            expect(admin_page.get_by_role("heading", name="Activity log")).to_be_visible()
            expect(admin_page.get_by_text("127.0.0.1").first).to_be_visible()

            row = admin_page.locator("tr.audit-row", has_text="e2e-upload.txt").first
            expect(row).to_be_visible()
            row.click()
            expect(admin_page.get_by_text("HeadlessChrome", exact=False).first).to_be_visible()
            expect(admin_page.get_by_text("HTTP method", exact=True)).to_be_visible()
            OUT.mkdir(parents=True, exist_ok=True)
            admin_screenshot = OUT / "audit-admin.png"
            admin_page.screenshot(path=str(admin_screenshot), full_page=True)

            # Search must narrow the server-side result.
            admin_page.get_by_placeholder("User, path, action, IP or User-Agent").fill(
                "e2e-renamed"
            )
            time.sleep(0.8)
            expect(admin_page.locator("tr.audit-row")).to_have_count(2)
            expect(admin_page.get_by_text("e2e-renamed.txt").first).to_be_visible()
            search_screenshot = OUT / "audit-admin-search.png"
            admin_page.screenshot(path=str(search_screenshot), full_page=True)

            # Non-admin: no sidebar tab and the API is forbidden.
            member_context = browser.new_context(
                locale="en-US", viewport={"width": 1400, "height": 1000}
            )
            member_page = member_context.new_page()
            login(member_page, base, "member", MEMBER_PASSWORD)
            expect(member_page.get_by_role("button", name="Activity log", exact=True)).to_have_count(0)
            member_token = member_page.evaluate("localStorage.getItem('jwt')")
            assert member_token
            forbidden = member_context.request.get(
                base + "/api/audit", headers={"X-Auth": member_token}
            )
            assert forbidden.status == 403, (forbidden.status, forbidden.text())
            member_screenshot = OUT / "audit-member.png"
            member_page.screenshot(path=str(member_screenshot), full_page=True)

            unauthenticated = member_context.request.get(base + "/api/audit")
            if unauthenticated.status == 403:
                # APIRequestContext shares cookies with the browser context; drop
                # the member's auth cookie to exercise the anonymous path.
                member_context.clear_cookies()
                unauthenticated = member_context.request.get(base + "/api/audit")
            assert unauthenticated.status == 401, unauthenticated.status

            browser.close()
            print("E2E PASS")
            print("admin screenshot:", admin_screenshot)
            print("search screenshot:", search_screenshot)
            print("member screenshot:", member_screenshot)
            print("audit entries:", len(entries), "actions:", sorted(actions))
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    main()
