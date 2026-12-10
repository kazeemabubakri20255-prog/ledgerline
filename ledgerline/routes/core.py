"""Registration, login, profiles, accounts and transaction history.

Challenges here: API1 (account lookup), API2 (via auth.py), API3 (profile fields), API4 (history size).
"""

from __future__ import annotations

import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from .. import auth
from ..db import hash_password
from ..flags import flag
from .deps import Ctx, ctx

router = APIRouter(prefix="/api/v2")

User = Annotated[sqlite3.Row, Depends(auth.current_user)]

# ---- auth -------------------------------------------------------------------------------------


class Register(BaseModel):
    username: str = Field(pattern=r"^[a-z0-9_]{3,20}$")
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=80)
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=120)


class Login(BaseModel):
    username: str
    password: str


@router.post("/auth/register", status_code=201)
def register(body: Register, c: Ctx = Depends(ctx)) -> dict:
    try:
        with c.db.tx() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, full_name, email, phone) VALUES (?, ?, ?, ?, '')",
                (body.username, hash_password(body.password), body.full_name, body.email),
            )
            number = f"01{cur.lastrowid:08d}"
            conn.execute("INSERT INTO accounts (user_id, number, balance) VALUES (?, ?, 0)", (cur.lastrowid, number))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "That username is taken.") from None
    return {"username": body.username, "account_number": number}


@router.post("/auth/login")
def login(body: Login, c: Ctx = Depends(ctx)) -> dict:
    return {"token": auth.login(c.settings, c.db, body.username, body.password), "token_type": "bearer"}


@router.post("/auth/session")
def start_session(body: Login, response: Response, c: Ctx = Depends(ctx)) -> dict:
    """Browser login for the wallet page: the token goes into an HttpOnly cookie."""
    token = auth.login(c.settings, c.db, body.username, body.password)
    return {"csrf_token": auth.start_session(c.settings, response, token)}


@router.delete("/auth/session", status_code=204)
def end_session(response: Response) -> None:
    auth.end_session(response)


# ---- profiles (API3) --------------------------------------------------------------------------

PUBLIC_PROFILE = ("username", "full_name")
OWN_PROFILE = ("username", "full_name", "email", "phone", "role", "kyc_tier")
# API3: what a customer may change about themselves. Role and KYC tier are decided by Ledgerline.
EDITABLE = {"full_name", "email", "phone"}
# API3 (vulnerable): every column the update query will happily write.
MASS_ASSIGNABLE = EDITABLE | {"role", "kyc_tier"}


def pick(row: sqlite3.Row, fields: tuple[str, ...]) -> dict[str, Any]:
    return {k: row[k] for k in fields}


@router.get("/users/me")
def me(user: User, c: Ctx = Depends(ctx)) -> dict:
    out = pick(user, OWN_PROFILE)
    if user["username"] == "ops":
        # Only someone holding a valid token for the operations account sees this (API2).
        out["notice"] = f"Operations console unlocked: {flag(c.settings.flag_seed, 'API2')}"
    return out


@router.patch("/users/me")
def update_me(user: User, body: Annotated[dict[str, Any], Body()], c: Ctx = Depends(ctx)) -> dict:
    allowed = MASS_ASSIGNABLE if c.settings.vulnerable else EDITABLE
    unknown = set(body) - allowed
    if unknown and not c.settings.vulnerable:
        # Refusing (rather than silently dropping) tells honest clients what went wrong.
        raise HTTPException(422, f"These fields can't be changed: {', '.join(sorted(unknown))}")
    changes = {k: v for k, v in body.items() if k in allowed}
    if changes:
        assignments = ", ".join(f"{k} = ?" for k in changes)  # keys come from a fixed allowlist
        with c.db.tx() as conn:
            conn.execute(f"UPDATE users SET {assignments} WHERE id = ?", (*changes.values(), user["id"]))
    return pick(c.db.one("SELECT * FROM users WHERE id = ?", user["id"]), OWN_PROFILE)


@router.get("/users/{username}")
def profile(username: str, _: User, c: Ctx = Depends(ctx)) -> dict:
    row = c.db.one("SELECT * FROM users WHERE username = ?", username)
    if row is None:
        raise HTTPException(404, "No such user.")
    if c.settings.vulnerable:
        # API3: the whole row goes out, and the client is trusted to show only the public part.
        return {k: row[k] for k in row.keys() if k not in ("password_hash", "legacy_api_key")}  # noqa: SIM118
    return pick(row, PUBLIC_PROFILE)


# ---- accounts (API1) --------------------------------------------------------------------------

ACCOUNT_FIELDS = ("id", "number", "balance", "memo")


@router.get("/accounts")
def my_accounts(user: User, c: Ctx = Depends(ctx)) -> list[dict]:
    return [pick(r, ACCOUNT_FIELDS) for r in c.db.all("SELECT * FROM accounts WHERE user_id = ?", user["id"])]


def owned_account(c: Ctx, user: sqlite3.Row, account_id: int) -> sqlite3.Row:
    row = c.db.one("SELECT * FROM accounts WHERE id = ?", account_id)
    # 404 for "not yours" as well as "doesn't exist", so IDs can't be probed.
    if row is None or row["user_id"] != user["id"]:
        raise HTTPException(404, "No such account.")
    return row


@router.get("/accounts/{account_id}")
def account(account_id: int, user: User, c: Ctx = Depends(ctx)) -> dict:
    if c.settings.vulnerable:
        # API1: authenticated, but never asks whether this account belongs to the caller.
        row = c.db.one("SELECT * FROM accounts WHERE id = ?", account_id)
        if row is None:
            raise HTTPException(404, "No such account.")
    else:
        row = owned_account(c, user, account_id)
    return pick(row, ACCOUNT_FIELDS)


# ---- transaction history (API4) ---------------------------------------------------------------

MAX_PAGE = 100
EXPENSIVE_PAGE = 1000


@router.get("/accounts/{account_id}/transactions")
def transactions(
    account_id: int,
    user: User,
    response: Response,
    c: Ctx = Depends(ctx),
    limit: int = Query(20, ge=1),
    offset: int = Query(0, ge=0),
) -> dict:
    owned_account(c, user, account_id)
    if not c.settings.vulnerable and limit > MAX_PAGE:
        # API4 fix: the server decides how much work one request may cause.
        raise HTTPException(422, f"limit can be at most {MAX_PAGE}; use offset to page.")
    rows = c.db.all(
        "SELECT id, amount, description FROM transactions WHERE account_id = ? ORDER BY id LIMIT ? OFFSET ?",
        account_id,
        limit,
        offset,
    )
    if len(rows) > EXPENSIVE_PAGE:
        response.headers["X-Ledgerline-Flag"] = flag(c.settings.flag_seed, "API4")
    return {"items": [dict(r) for r in rows], "limit": limit, "offset": offset}


@router.get("/accounts/{account_id}/statement")
def statement(account_id: int, user: User, c: Ctx = Depends(ctx), format: str = "json") -> dict:
    row = owned_account(c, user, account_id)
    if format != "json":
        # API8: an unhandled error. What the client sees depends on the error handler in app.py.
        raise NotImplementedError(f"statement renderer for {format!r} is not installed")
    return {"account": row["number"], "balance": row["balance"]}
