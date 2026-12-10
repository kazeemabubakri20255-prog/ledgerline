"""Each challenge: the exploit works in vulnerable mode and is refused in secure mode.

These tests are spoilers by design. They're the proof that every vulnerability is real and that every
fix holds, so read docs/solutions/ first if you want to solve the lab yourself.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import httpx
import jwt

from ledgerline.config import WEAK_JWT_SECRET

# ---- API1 BOLA --------------------------------------------------------------------------------


def test_api1_any_account_is_readable(vuln):
    r = vuln.client.get("/api/v2/accounts/2", headers=vuln.h())
    assert r.status_code == 200
    assert vuln.flag("API1") in r.json()["memo"]


def test_api1_fixed_other_accounts_look_missing(secure):
    assert secure.client.get("/api/v2/accounts/2", headers=secure.h()).status_code == 404
    mine = secure.client.get("/api/v2/accounts", headers=secure.h()).json()[0]["id"]
    assert secure.client.get(f"/api/v2/accounts/{mine}", headers=secure.h()).status_code == 200


# ---- API2 Broken Authentication ---------------------------------------------------------------


def forged(subject: str, key: str = WEAK_JWT_SECRET) -> str:
    now = datetime.now(UTC)
    return jwt.encode({"sub": subject, "iat": now, "exp": now + timedelta(hours=1)}, key, algorithm="HS256")


def test_api2_weak_key_lets_anyone_forge_an_admin_token(vuln):
    # The key is recovered offline from any token (e.g. hashcat -m 16500 with a wordlist).
    jwt.decode(vuln.token, WEAK_JWT_SECRET, algorithms=["HS256"])
    r = vuln.client.get("/api/v2/users/me", headers=vuln.h(forged("ops")))
    assert r.status_code == 200
    assert vuln.flag("API2") in r.json()["notice"]


def test_api2_fixed_forged_tokens_are_rejected(secure):
    assert secure.client.get("/api/v2/users/me", headers=secure.h(forged("ops"))).status_code == 401


def test_api2_unlimited_password_guessing(vuln):
    for _ in range(20):
        assert vuln.login("player", "wrong").status_code == 401
    assert vuln.login("player", "correct horse").status_code == 200


def test_api2_fixed_lockout_after_five_failures(secure):
    for _ in range(5):
        assert secure.login("player", "wrong").status_code == 401
    # Locked: even the right password is refused for now.
    assert secure.login("player", "correct horse").status_code == 429


def test_api2_unknown_and_wrong_password_look_the_same(lab):
    assert lab.login("nobody", "x").json() == lab.login("player", "x").json()


# ---- API3 Broken Object Property Level Authorization ------------------------------------------


def test_api3_profiles_leak_internal_fields(vuln):
    r = vuln.client.get("/api/v2/users/ben", headers=vuln.h())
    assert vuln.flag("API3") in r.json()["support_note"]
    assert "phone" in r.json()


def test_api3_fixed_profiles_are_public_fields_only(secure):
    assert secure.client.get("/api/v2/users/ben", headers=secure.h()).json() == {
        "username": "ben",
        "full_name": "Ben Adeyemi",
    }


def test_api3_mass_assignment_raises_own_tier_and_role(vuln):
    r = vuln.client.patch("/api/v2/users/me", headers=vuln.h(), json={"kyc_tier": 3, "role": "admin"})
    assert (r.json()["kyc_tier"], r.json()["role"]) == (3, "admin")


def test_api3_fixed_protected_fields_are_refused(secure):
    r = secure.client.patch("/api/v2/users/me", headers=secure.h(), json={"kyc_tier": 3})
    assert r.status_code == 422
    me = secure.client.get("/api/v2/users/me", headers=secure.h()).json()
    assert (me["kyc_tier"], me["role"]) == (1, "customer")
    ok = secure.client.patch("/api/v2/users/me", headers=secure.h(), json={"full_name": "P. One"})
    assert ok.json()["full_name"] == "P. One"


# ---- API4 Unrestricted Resource Consumption ---------------------------------------------------


def ada_token(lab) -> str:
    # Ada's random password is unknown; reuse API2's forging only in vulnerable mode.
    return forged("ada")


def test_api4_unbounded_page_size(vuln):
    r = vuln.client.get("/api/v2/accounts/1/transactions?limit=100000", headers=vuln.h(ada_token(vuln)))
    assert len(r.json()["items"]) == 2500
    assert r.headers["X-Ledgerline-Flag"] == vuln.flag("API4")


def test_api4_fixed_page_size_is_capped(secure):
    mine = secure.client.get("/api/v2/accounts", headers=secure.h()).json()[0]["id"]
    r = secure.client.get(f"/api/v2/accounts/{mine}/transactions?limit=100000", headers=secure.h())
    assert r.status_code == 422
    ok = secure.client.get(f"/api/v2/accounts/{mine}/transactions?limit=100", headers=secure.h())
    assert ok.status_code == 200


# ---- API5 Broken Function Level Authorization -------------------------------------------------


def test_api5_customers_reach_admin_functions(vuln):
    r = vuln.client.get("/api/v2/admin/audit-log", headers=vuln.h())
    assert any(vuln.flag("API5") in row["action"] for row in r.json())


def test_api5_fixed_customers_are_forbidden(secure):
    assert secure.client.get("/api/v2/admin/audit-log", headers=secure.h()).status_code == 403


def test_admin_endpoints_need_a_token_in_both_modes(lab):
    assert lab.client.get("/api/v2/admin/audit-log").status_code == 401


# ---- API6 Unrestricted Access to Sensitive Business Flows -------------------------------------


def balance(lab) -> int:
    return lab.client.get("/api/v2/accounts", headers=lab.h()).json()[0]["balance"]


def test_api6_coupon_can_be_redeemed_forever(vuln):
    for _ in range(10):
        r = vuln.client.post("/api/v2/coupons/redeem", headers=vuln.h(), json={"code": "welcome500"})
    assert r.json()["flag"] == vuln.flag("API6")
    assert balance(vuln) == 10 * 500_00


def test_api6_fixed_once_per_customer(secure):
    assert (
        secure.client.post("/api/v2/coupons/redeem", headers=secure.h(), json={"code": "WELCOME500"}).status_code == 200
    )
    assert (
        secure.client.post("/api/v2/coupons/redeem", headers=secure.h(), json={"code": "WELCOME500"}).status_code == 409
    )
    assert balance(secure) == 500_00


# ---- API7 Server Side Request Forgery ---------------------------------------------------------


def loopback_transport(lab) -> httpx.ASGITransport:
    # Lets the app fetch from itself as 127.0.0.1, which is what happens in a real deployment.
    return httpx.ASGITransport(app=lab.app, client=("127.0.0.1", 40000))


def test_internal_metadata_is_hidden_from_outside(lab):
    assert lab.client.get("/internal/metadata").status_code == 404


def test_api7_avatar_fetch_reads_internal_service(vuln):
    vuln.app.state.fetch_transport = loopback_transport(vuln)
    r = vuln.client.post(
        "/api/v2/users/me/avatar", headers=vuln.h(), json={"url": "http://127.0.0.1:8000/internal/metadata"}
    )
    assert vuln.flag("API7") in r.json()["preview"]


def test_api7_fixed_internal_and_plain_http_urls_are_refused(secure):
    secure.app.state.fetch_transport = loopback_transport(secure)
    for url in [
        "http://127.0.0.1:8000/internal/metadata",
        "https://127.0.0.1/internal/metadata",
        "https://localhost/internal/metadata",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/internal/metadata",
        "file:///etc/passwd",
    ]:
        r = secure.client.post("/api/v2/users/me/avatar", headers=secure.h(), json={"url": url})
        assert r.status_code == 422, url


# ---- API8 Security Misconfiguration -----------------------------------------------------------


def test_api8_errors_leak_traceback_and_config(vuln):
    r = vuln.client.get("/api/v2/accounts/4/statement?format=pdf", headers=vuln.h())
    assert r.status_code == 500
    assert r.json()["debug"]["build"] == vuln.flag("API8")
    assert any("NotImplementedError" in line for line in r.json()["traceback"])


def test_api8_cors_trusts_every_origin(vuln):
    r = vuln.client.get("/api/v2/lab/challenges", headers={"Origin": "https://evil.example"})
    assert r.headers["access-control-allow-origin"] == "https://evil.example"
    assert r.headers["access-control-allow-credentials"] == "true"


def test_api8_fixed_generic_errors_and_no_cors(secure):
    r = secure.client.get("/api/v2/accounts/4/statement?format=pdf", headers=secure.h())
    assert r.status_code == 500
    assert r.json() == {"error": "Something went wrong. It has been logged."}
    cors = secure.client.get("/api/v2/lab/challenges", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in cors.headers


# ---- API9 Improper Inventory Management -------------------------------------------------------


def test_api9_forgotten_v1_endpoint_needs_no_auth(vuln):
    r = vuln.client.get("/api/v1/users/ops")
    assert r.json()["legacy_api_key"] == vuln.flag("API9")
    assert "password_hash" not in r.json()


def test_api9_fixed_v1_is_retired(secure):
    assert secure.client.get("/api/v1/users/ops").status_code == 410


# ---- API10 Unsafe Consumption of APIs ---------------------------------------------------------


def webhook(lab, body: dict, secret: str | None):
    raw = json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if secret is not None:
        headers["X-Paygate-Signature"] = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return lab.client.post("/api/v2/webhooks/paygate", content=raw, headers=headers)


def event(lab, reference="pg_1", amount=1_000_000_00):
    return {"event": "charge.success", "reference": reference, "account_number": lab.account_number, "amount": amount}


def test_api10_unsigned_webhook_mints_money(vuln):
    r = webhook(vuln, event(vuln), secret=None)
    assert r.json()["flag"] == vuln.flag("API10")
    assert balance(vuln) == 1_000_000_00


def test_api10_fixed_unsigned_and_forged_webhooks_are_rejected(secure):
    assert webhook(secure, event(secure), secret=None).status_code == 401
    assert webhook(secure, event(secure), secret="guess").status_code == 401
    assert balance(secure) == 0


def test_api10_fixed_signed_webhook_credits_once(secure):
    from tests.conftest import PAYGATE_SECRET

    assert webhook(secure, event(secure, amount=5000), PAYGATE_SECRET).json()["status"] == "credited"
    assert webhook(secure, event(secure, amount=5000), PAYGATE_SECRET).json()["status"] == "duplicate"
    assert balance(secure) == 5000
