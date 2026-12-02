"""Disposable end-to-end check for audit notifications and CSV export.

Starts an isolated File Browser instance with its own temp database and root,
generates audit events as a second user, verifies the admin unread badge and the
streamed CSV download in Chromium. Never touches the compose deployment.
"""

import csv
import io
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
MEMBER_UA = '=HYPERLINK("http://evil.example","click")'
CSV_HEADER = [
    "time",
    "action",
    "user",
    "user id",
    "path",
    "destination",
    "size",
    "ip",
    "user agent",
    "method",
    "request path",
    "success",
    "share id",
]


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


def unread_count(context, base, token):
    response = context.request.get(
        base + "/api/audit/unread", headers={"X-Auth": token}
    )
    assert response.status == 200, (response.status, response.text())
    return response.json()["unread"]


def wait_for_unread(context, base, token, minimum, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        count = unread_count(context, base, token)
        if count >= minimum:
            return count
        time.sleep(0.2)
    raise AssertionError(f"unread count never reached {minimum}")


def main():
    work = Path(tempfile.mkdtemp(prefix="fb-audit-extras-", dir="/tmp/opencode"))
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
            raise RuntimeError(
                f"server did not become ready:\n{log.read_text(errors='replace')}"
            )

        OUT.mkdir(parents=True, exist_ok=True)

        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=CHROMIUM, args=["--no-sandbox"]
            )
            admin_context = browser.new_context(
                locale="en-US", viewport={"width": 1400, "height": 1000}
            )
            admin_page = admin_context.new_page()
            login(admin_page, base, "admin", password)
            admin_token = admin_page.evaluate("localStorage.getItem('jwt')")
            assert admin_token

            # Let the admin's own login entry land before taking a baseline.
            time.sleep(1)
            initial_unread = unread_count(admin_context, base, admin_token)
            print("initial unread:", initial_unread)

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
            member_id = int(response.headers["location"].rsplit("/", 1)[-1])

            member_context = browser.new_context(
                locale="en-US", viewport={"width": 1400, "height": 1000}
            )
            member_page = member_context.new_page()
            login(member_page, base, "member", MEMBER_PASSWORD)
            member_token = member_page.evaluate("localStorage.getItem('jwt')")
            assert member_token

            member_headers = {"X-Auth": member_token, "User-Agent": MEMBER_UA}
            response = member_context.request.post(
                base + "/api/resources/member-file.txt",
                headers=member_headers,
                data=b"member audit payload\n",
            )
            assert response.status == 200, (response.status, response.text())
            response = member_context.request.get(
                base + "/api/raw/member-file.txt", headers=member_headers
            )
            assert response.status == 200, (response.status, response.text())
            assert response.body() == b"member audit payload\n"

            # Member login + upload + download are three new events for the
            # admin, who has not reloaded the page.
            expected_unread = wait_for_unread(
                admin_context, base, admin_token, initial_unread + 3
            )
            print("unread after member events:", expected_unread)

            badge = admin_page.locator(".audit-unread")
            expect(badge).to_have_text(str(expected_unread), timeout=75000)
            unread_screenshot = OUT / "audit-badge-unread.png"
            admin_page.screenshot(path=str(unread_screenshot), full_page=True)
            print("unread screenshot:", unread_screenshot)

            # Enough additional events to exercise the 99+ cap. A reload is
            # allowed here because live polling was already proven above.
            for index in range(100):
                response = member_context.request.post(
                    base + f"/api/resources/bulk-{index:03d}.txt",
                    headers=member_headers,
                    data=b"bulk\n",
                )
                assert response.status == 200, (
                    response.status,
                    response.text(),
                )
            wait_for_unread(
                admin_context, base, admin_token, expected_unread + 100
            )

            admin_page.reload()
            admin_page.locator("#upload-input").wait_for(
                state="attached", timeout=30000
            )
            expect(badge).to_have_text("99+", timeout=30000)
            capped_screenshot = OUT / "audit-badge-99plus.png"
            admin_page.screenshot(path=str(capped_screenshot), full_page=True)
            print("99+ screenshot:", capped_screenshot)

            # Opening the log marks everything as seen and clears the badge.
            admin_page.get_by_role(
                "button", name="Activity log", exact=True
            ).click()
            admin_page.wait_for_url("**/audit")
            expect(
                admin_page.get_by_role("heading", name="Activity log")
            ).to_be_visible()
            expect(badge).to_have_count(0, timeout=30000)
            cleared_screenshot = OUT / "audit-badge-cleared.png"
            admin_page.screenshot(path=str(cleared_screenshot), full_page=True)
            print("cleared screenshot:", cleared_screenshot)

            admin_page.reload()
            expect(
                admin_page.get_by_role("heading", name="Activity log")
            ).to_be_visible()
            expect(badge).to_have_count(0)
            after_reload_screenshot = OUT / "audit-badge-after-reload.png"
            admin_page.screenshot(
                path=str(after_reload_screenshot), full_page=True
            )
            print("after reload screenshot:", after_reload_screenshot)

            # Filter by search, action and user, then export the whole result
            # (not only the visible page).
            filters = admin_page.locator(".audit-filters select")
            filters.nth(1).locator("option", has_text="member").wait_for(
                state="attached"
            )
            admin_page.get_by_placeholder(
                "User, path, action, IP or User-Agent"
            ).fill("member-file")
            filters.nth(0).select_option("download")
            filters.nth(1).select_option(label="member")
            expect(admin_page.locator("tr.audit-row")).to_have_count(
                1, timeout=15000
            )
            filtered_screenshot = OUT / "audit-csv-filtered.png"
            admin_page.screenshot(
                path=str(filtered_screenshot), full_page=True
            )
            print("filtered screenshot:", filtered_screenshot)

            with admin_page.expect_download(timeout=30000) as download_info:
                admin_page.get_by_role(
                    "button", name="Export CSV", exact=True
                ).click()
            download = download_info.value
            assert re.fullmatch(
                r"audit-log-\d{4}-\d{2}-\d{2}-\d{4}\.csv",
                download.suggested_filename,
            ), download.suggested_filename
            sample_csv = OUT / "audit-csv-sample.csv"
            download.save_as(sample_csv)

            raw = sample_csv.read_bytes()
            assert raw.startswith(b"\xef\xbb\xbf"), raw[:8]
            rows = list(
                csv.reader(io.StringIO(raw.decode("utf-8-sig")))
            )
            assert rows[0] == CSV_HEADER, rows[0]
            data = [row for row in rows[1:] if row]
            assert len(data) == 1, data
            row = data[0]
            assert len(row) == len(CSV_HEADER), row
            assert row[1] == "download", row
            assert row[2] == "member", row
            assert row[3] == str(member_id), row
            assert row[4] == "/member-file.txt", row
            assert row[7] == "127.0.0.1", row
            assert row[8].startswith("'="), row[8]
            assert row[11] == "true", row
            for cell in row:
                assert not cell.startswith(("=", "+", "-", "@")), cell
            print("sample CSV:", sample_csv)

            # Non-admin: no badge, no sidebar tab, forbidden endpoints.
            expect(member_page.locator(".audit-unread")).to_have_count(0)
            expect(
                member_page.get_by_role(
                    "button", name="Activity log", exact=True
                )
            ).to_have_count(0)
            member_screenshot = OUT / "audit-badge-member.png"
            member_page.screenshot(
                path=str(member_screenshot), full_page=True
            )
            print("member screenshot:", member_screenshot)

            for method, path in (
                ("GET", "/api/audit/unread"),
                ("POST", "/api/audit/seen"),
                ("GET", "/api/audit/export"),
            ):
                response = member_context.request.fetch(
                    base + path,
                    method=method,
                    headers={"X-Auth": member_token},
                )
                assert response.status == 403, (
                    method,
                    path,
                    response.status,
                    response.text(),
                )

            anonymous = browser.new_context()
            for method, path in (
                ("GET", "/api/audit/unread"),
                ("POST", "/api/audit/seen"),
                ("GET", "/api/audit/export"),
            ):
                response = anonymous.request.fetch(
                    base + path, method=method
                )
                assert response.status == 401, (
                    method,
                    path,
                    response.status,
                    response.text(),
                )

            browser.close()
            print("E2E PASS")
            print("unread:", unread_screenshot)
            print("99+:", capped_screenshot)
            print("cleared:", cleared_screenshot)
            print(
                "after reload:",
                after_reload_screenshot,
            )
            print("filtered:", filtered_screenshot)
            print("sample:", sample_csv)
            print("member:", member_screenshot)
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    main()
