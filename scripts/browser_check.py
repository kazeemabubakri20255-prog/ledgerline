"""End-to-end check of the API8 CORS challenge in a real browser.

Starts the API in the given mode and the attacker page, signs in through the wallet page in Chromium,
then opens the attacker page in the same browser and reports whether it could read the wallet.

    python scripts/browser_check.py vulnerable   # expects "stolen"
    python scripts/browser_check.py secure       # expects "blocked"

Needs: pip install playwright && playwright install chromium
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request

from playwright.sync_api import sync_playwright

API = "http://127.0.0.1:8000"
EVIL = "http://127.0.0.1:9000"


def wait_for(url: str) -> None:
    for _ in range(50):
        try:
            urllib.request.urlopen(url, timeout=1)
            return
        except OSError:
            time.sleep(0.2)
    raise SystemExit(f"{url} didn't start")


def post(path: str, body: dict) -> None:
    req = urllib.request.Request(API + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=5)


def main(mode: str) -> int:
    env = {**os.environ, "LEDGERLINE_MODE": mode}
    procs = [
        subprocess.Popen([sys.executable, "-m", "ledgerline"], env=env),
        subprocess.Popen([sys.executable, "-m", "ledgerline.attacker"]),
    ]
    try:
        wait_for(API + "/")
        wait_for(EVIL + "/")
        post(
            "/api/v2/auth/register",
            {"username": "victim", "password": "victim-password", "full_name": "Vic Tim", "email": "v@lab.test"},
        )
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH") or None)
            # One context = one browser profile, so both tabs share the victim's cookies.
            context = browser.new_context()
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))

            page.goto(API + "/app/")
            page.fill("input[name=username]", "victim")
            page.fill("input[name=password]", "victim-password")
            page.click("button[type=submit]")
            page.wait_for_selector("#wallet-view:not([hidden])")
            assert page.text_content("#name") == "Vic Tim"

            page.click("#redeem")
            # Selector waits, not wait_for_function: the wallet's CSP rightly blocks eval.
            page.wait_for_selector("#redeem-result:not(:empty)")
            redeemed = page.text_content("#redeem-result")

            evil = context.new_page()
            evil.goto(EVIL + "/")
            evil.wait_for_function("document.getElementById('verdict').textContent !== 'Trying…'")
            verdict = evil.text_content("#verdict")
            stolen = evil.text_content("#out")
            browser.close()

        print(f"[{mode}] wallet coupon: {redeemed}")
        print(f"[{mode}] attacker page: {verdict}")
        if errors:
            print(f"[{mode}] page errors: {errors}")
            return 1
        expected = "Stolen" if mode == "vulnerable" else "Blocked"
        if not verdict.startswith(expected) or (mode == "vulnerable" and "Vic Tim" not in stolen):
            print(f"[{mode}] expected the attack to be {expected.lower()}")
            return 1
        return 0
    finally:
        for proc in procs:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "vulnerable"))
