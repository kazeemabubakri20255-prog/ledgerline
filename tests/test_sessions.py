"""Browser sessions: cookies, CSRF protection, and the CORS half of API8 with real cookies."""

from __future__ import annotations

EVIL = "http://127.0.0.1:9000"


def session(lab):
    r = lab.client.post("/api/v2/auth/session", json={"username": "player", "password": "correct horse"})
    assert r.status_code == 200
    return r


def test_session_cookie_flags(lab):
    cookies = session(lab).headers.get_list("set-cookie")
    sess = next(c for c in cookies if c.startswith("ll_session="))
    csrf = next(c for c in cookies if c.startswith("ll_csrf="))
    assert "HttpOnly" in sess
    assert ("SameSite=lax" if lab.vulnerable else "SameSite=strict") in sess
    assert "HttpOnly" not in csrf  # the wallet page has to read it


def test_cookie_authenticates_reads(lab):
    session(lab)
    assert lab.client.get("/api/v2/users/me").json()["username"] == "player"


def test_logout_clears_the_session(lab):
    session(lab)
    assert lab.client.delete("/api/v2/auth/session").status_code == 204
    assert lab.client.get("/api/v2/users/me").status_code == 401


def test_bad_session_login_sets_no_cookie(lab):
    r = lab.client.post("/api/v2/auth/session", json={"username": "player", "password": "wrong"})
    assert r.status_code == 401
    assert "set-cookie" not in r.headers


# ---- CSRF -------------------------------------------------------------------------------------


def redeem(lab, headers=None):
    return lab.client.post("/api/v2/coupons/redeem", json={"code": "WELCOME500"}, headers=headers or {})


def test_vulnerable_cookie_writes_need_no_csrf_token(vuln):
    session(vuln)
    assert redeem(vuln).status_code == 200


def test_secure_cookie_writes_need_the_csrf_token(secure):
    token = session(secure).json()["csrf_token"]
    assert redeem(secure).status_code == 403
    assert redeem(secure, {"X-Ledgerline-CSRF": "wrong"}).status_code == 403
    assert redeem(secure, {"X-Ledgerline-CSRF": token}).status_code == 200


def test_bearer_requests_are_not_subject_to_csrf(secure):
    assert redeem(secure, secure.h()).status_code == 200


# ---- API8: CORS with credentials --------------------------------------------------------------


def test_api8_any_origin_can_read_a_signed_in_users_data(vuln):
    session(vuln)
    r = vuln.client.get("/api/v2/accounts", headers={"Origin": EVIL})
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == EVIL
    assert r.headers["access-control-allow-credentials"] == "true"


def test_api8_preflight_is_approved_for_any_origin(vuln):
    r = vuln.client.options(
        "/api/v2/coupons/redeem",
        headers={
            "Origin": EVIL,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == EVIL


def test_api8_fixed_browsers_get_no_cors_permission(secure):
    session(secure)
    r = secure.client.get("/api/v2/accounts", headers={"Origin": EVIL})
    # The server answers, but without CORS headers the browser won't show the response to the page.
    assert "access-control-allow-origin" not in r.headers


# ---- wallet page ------------------------------------------------------------------------------


def test_wallet_page_is_served_with_a_strict_csp(lab):
    r = lab.client.get("/app/")
    assert r.status_code == 200 and "Ledgerline wallet" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert lab.client.get("/app/wallet.js").status_code == 200
