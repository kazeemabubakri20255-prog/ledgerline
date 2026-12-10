"""Admin, coupons, avatars, the legacy v1 API and payment webhooks.

Challenges here: API5 (admin), API6 (coupons), API7 (avatar URL), API9 (v1), API10 (webhooks).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import sqlite3
from typing import Annotated
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import auth
from ..flags import flag
from .deps import Ctx, ctx

router = APIRouter()
User = Annotated[sqlite3.Row, Depends(auth.current_user)]

# ---- admin (API5) -----------------------------------------------------------------------------


def require_admin(user: User, c: Ctx = Depends(ctx)) -> sqlite3.Row:
    # API5: the vulnerable build stops at "is someone logged in?".
    if not c.settings.vulnerable and user["role"] != "admin":
        raise HTTPException(403, "Admins only.")
    return user


@router.get("/api/v2/admin/audit-log")
def audit_log(_: Annotated[sqlite3.Row, Depends(require_admin)], c: Ctx = Depends(ctx)) -> list[dict]:
    return [dict(r) for r in c.db.all("SELECT * FROM audit_log ORDER BY id")]


# ---- coupons (API6) ---------------------------------------------------------------------------

COUPONS = {"WELCOME500": 500_00}  # kobo
ABUSE_THRESHOLD = 10


class Redeem(BaseModel):
    code: str


@router.post("/api/v2/coupons/redeem")
def redeem(body: Redeem, user: User, c: Ctx = Depends(ctx)) -> dict:
    value = COUPONS.get(body.code.strip().upper())
    if value is None:
        raise HTTPException(404, "Unknown coupon.")
    code = body.code.strip().upper()
    with c.db.tx() as conn:
        used = conn.execute(
            "SELECT COUNT(*) FROM redemptions WHERE user_id = ? AND code = ?", (user["id"], code)
        ).fetchone()[0]
        # API6 fix: a welcome bonus is once per customer, checked in the same transaction as the credit.
        if used and not c.settings.vulnerable:
            raise HTTPException(409, "You've already used this coupon.")
        conn.execute("INSERT INTO redemptions (user_id, code) VALUES (?, ?)", (user["id"], code))
        conn.execute(
            "UPDATE accounts SET balance = balance + ? WHERE id = (SELECT MIN(id) FROM accounts WHERE user_id = ?)",
            (value, user["id"]),
        )
    out = {"credited": value, "times_redeemed": used + 1}
    if used + 1 >= ABUSE_THRESHOLD:
        out["flag"] = flag(c.settings.flag_seed, "API6")
    return out


# ---- avatar from URL (API7) -------------------------------------------------------------------

MAX_FETCH_BYTES = 64 * 1024


class AvatarUrl(BaseModel):
    url: str = Field(max_length=2048)


def _public_address(host: str) -> bool:
    """True only if every address the host resolves to is publicly routable."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    addrs = {ipaddress.ip_address(i[4][0]) for i in infos}
    return bool(addrs) and all(a.is_global for a in addrs)


@router.post("/api/v2/users/me/avatar")
async def avatar_from_url(body: AvatarUrl, user: User, request: Request, c: Ctx = Depends(ctx)) -> dict:
    parts = urlsplit(body.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HTTPException(422, "The avatar URL must be http or https.")
    if not c.settings.vulnerable:  # noqa: SIM102 (kept separate so the fix reads on its own)
        # API7 fix: only https, only hosts that resolve to public addresses, and no redirects.
        # (A production fix would also pin the resolved address for the connection itself.)
        if parts.scheme != "https" or not _public_address(parts.hostname):
            raise HTTPException(422, "That URL isn't allowed for avatars.")
    transport = getattr(request.app.state, "fetch_transport", None)
    async with httpx.AsyncClient(transport=transport, timeout=3, follow_redirects=c.settings.vulnerable) as client:
        try:
            resp = await client.get(body.url)
        except httpx.HTTPError as e:
            raise HTTPException(502, f"Couldn't fetch the avatar: {type(e).__name__}") from None
    data = resp.content[:MAX_FETCH_BYTES]
    out = {"status": resp.status_code, "content_type": resp.headers.get("content-type", ""), "size": len(data)}
    if c.settings.vulnerable:
        # API7: echoing what was fetched turns a blind SSRF into one that reads responses.
        out["preview"] = data[:400].decode("utf-8", "replace")
    return out


@router.get("/internal/metadata", include_in_schema=False)
def internal_metadata(request: Request, c: Ctx = Depends(ctx)) -> dict:
    """Stands in for a cloud metadata service: reachable only from the server itself."""
    client = request.client.host if request.client else ""
    if client not in ("127.0.0.1", "::1"):
        raise HTTPException(404, "Not Found")
    return {"instance": "ledgerline-api-1", "region": "lagos-1", "credential": flag(c.settings.flag_seed, "API7")}


# ---- legacy v1 (API9) -------------------------------------------------------------------------


@router.get("/api/v1/users/{username}", deprecated=True)
def v1_user(username: str, c: Ctx = Depends(ctx)) -> dict:
    if not c.settings.vulnerable:
        # API9 fix: retired versions are switched off, not just left out of the docs.
        raise HTTPException(410, "API v1 has been retired. Use /api/v2.")
    row = c.db.one("SELECT * FROM users WHERE username = ?", username)
    if row is None:
        raise HTTPException(404, "No such user.")
    # API9: written before authentication existed, and nobody remembered it was still deployed.
    return {k: row[k] for k in row.keys() if k != "password_hash"}  # noqa: SIM118 (sqlite3.Row iterates values)


# ---- Paygate webhooks (API10) -----------------------------------------------------------------


def sign_paygate(secret: str, raw_body: bytes) -> str:
    return hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()


@router.post("/api/v2/webhooks/paygate")
async def paygate_webhook(request: Request, c: Ctx = Depends(ctx)) -> dict:
    raw = await request.body()
    signature = request.headers.get("x-paygate-signature", "")
    verified = hmac.compare_digest(sign_paygate(c.settings.paygate_secret, raw), signature)
    if not verified and not c.settings.vulnerable:
        # API10 fix: data from a third party is untrusted until its signature checks out.
        raise HTTPException(401, "Invalid signature.")
    try:
        event = json.loads(raw)
        kind, reference = event["event"], str(event["reference"])
        number, amount = str(event["account_number"]), int(event["amount"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, "Malformed event.") from None
    if kind != "charge.success" or amount <= 0:
        return {"status": "ignored"}
    with c.db.tx() as conn:
        seen = conn.execute(
            "SELECT 1 FROM transactions WHERE description = ?", (f"Paygate top-up {reference}",)
        ).fetchone()
        if seen and not c.settings.vulnerable:
            return {"status": "duplicate"}
        cur = conn.execute("UPDATE accounts SET balance = balance + ? WHERE number = ?", (amount, number))
        if cur.rowcount == 0:
            raise HTTPException(404, "No such account.")
        acct = conn.execute("SELECT id FROM accounts WHERE number = ?", (number,)).fetchone()["id"]
        conn.execute(
            "INSERT INTO transactions (account_id, amount, description) VALUES (?, ?, ?)",
            (acct, amount, f"Paygate top-up {reference}"),
        )
    out = {"status": "credited", "amount": amount}
    if not verified:
        out["flag"] = flag(c.settings.flag_seed, "API10")
    return out
