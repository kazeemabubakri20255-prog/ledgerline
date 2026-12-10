"""Login, tokens, browser sessions and the current-user dependency.

API2 Broken Authentication lives here:
- vulnerable: tokens are HS256 JWTs signed with a dictionary word, and failed logins are never
  counted, so passwords can be guessed and tokens can be forged offline.
- secure: a random 256-bit signing key, and five failed logins lock the username for 15 minutes.

Browsers log in with a session cookie instead of a bearer header. Cookies are sent automatically,
including on requests other sites trigger, so the secure build also requires a CSRF token (the
double-submit pattern) on every state-changing request that authenticates with the cookie.
"""

from __future__ import annotations

import secrets
import time
import warnings
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import Settings
from .db import Database, check_password

# PyJWT rightly warns about the weak key. In this lab that's the point, so keep logs readable.
warnings.filterwarnings("ignore", category=jwt.warnings.InsecureKeyLengthWarning)

SESSION_COOKIE = "ll_session"
CSRF_COOKIE = "ll_csrf"
CSRF_HEADER = "x-ledgerline-csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60

bearer = HTTPBearer(auto_error=False)


def issue_token(settings: Settings, username: str) -> str:
    now = datetime.now(UTC)
    claims = {"sub": username, "iat": now, "exp": now + timedelta(minutes=settings.token_minutes)}
    return jwt.encode(claims, settings.signing_key, algorithm="HS256")


def login(settings: Settings, db: Database, username: str, password: str) -> str:
    user = db.one("SELECT * FROM users WHERE username = ?", username)
    now = time.time()
    if not settings.vulnerable and user is not None and user["locked_until"] > now:
        raise HTTPException(429, "Too many failed logins. Try again later.")
    if user is None or not check_password(password, user["password_hash"]):
        if not settings.vulnerable and user is not None:
            failed = user["failed_logins"] + 1
            locked = now + LOCKOUT_SECONDS if failed >= MAX_FAILED_LOGINS else 0
            with db.tx() as c:
                c.execute(
                    "UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                    (0 if locked else failed, locked, user["id"]),
                )
        # Same message for unknown users and wrong passwords, in both modes.
        raise HTTPException(401, "Invalid username or password.")
    with db.tx() as c:
        c.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    return issue_token(settings, username)


def start_session(settings: Settings, response: Response, token: str) -> str:
    """Set the session and CSRF cookies. Returns the CSRF token for the page to send back."""
    csrf = secrets.token_urlsafe(24)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.token_minutes * 60,
        httponly=True,  # page scripts never need the session itself
        samesite="lax" if settings.vulnerable else "strict",
        path="/",
    )
    # Readable by the wallet page on purpose: it copies this into the CSRF header.
    response.set_cookie(CSRF_COOKIE, csrf, max_age=settings.token_minutes * 60, samesite="strict", path="/")
    return csrf


def end_session(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


def _decode(settings: Settings, token: str) -> dict:
    try:
        return jwt.decode(token, settings.signing_key, algorithms=["HS256"], options={"require": ["sub", "exp"]})
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token.", headers={"WWW-Authenticate": "Bearer"}) from None


def current_user(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
    settings: Settings = request.app.state.settings
    db: Database = request.app.state.db
    if creds is not None:
        token = creds.credentials
    elif cookie := request.cookies.get(SESSION_COOKIE):
        token = cookie
        # The browser attached this cookie by itself, so prove the request came from our own page.
        if not settings.vulnerable and request.method not in SAFE_METHODS:
            sent = request.headers.get(CSRF_HEADER, "")
            expected = request.cookies.get(CSRF_COOKIE, "")
            if not expected or not secrets.compare_digest(sent, expected):
                raise HTTPException(403, "Missing or invalid CSRF token.")
    else:
        raise HTTPException(401, "Missing bearer token or session.", headers={"WWW-Authenticate": "Bearer"})
    claims = _decode(settings, token)
    user = db.one("SELECT * FROM users WHERE username = ?", claims["sub"])
    if user is None:
        raise HTTPException(401, "Invalid or expired token.")
    return user
