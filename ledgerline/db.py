"""In-memory SQLite database, reset every time the app starts.

Everything is fictional: Northbank-style wallets for made-up people in a made-up city.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any

from .config import Settings
from .flags import flag

SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer',     -- customer | support | admin
    kyc_tier INTEGER NOT NULL DEFAULT 1,       -- 1..3, raised only after identity checks
    support_note TEXT NOT NULL DEFAULT '',     -- internal, never meant for customers
    legacy_api_key TEXT NOT NULL DEFAULT '',   -- only the old v1 API ever used this
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0
);
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    number TEXT UNIQUE NOT NULL,
    balance INTEGER NOT NULL DEFAULT 0,        -- kobo
    memo TEXT NOT NULL DEFAULT ''
);
CREATE TABLE transactions (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    amount INTEGER NOT NULL,
    description TEXT NOT NULL
);
CREATE TABLE beneficiaries (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    label TEXT NOT NULL                        -- saved payee, shown only by the GraphQL API
);
CREATE TABLE redemptions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    code TEXT NOT NULL
);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL
);
"""

PBKDF2_ROUNDS = 120_000


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ROUNDS).hex()
    return f"pbkdf2${salt}${digest}"


def check_password(password: str, stored: str) -> bool:
    _, salt, _ = stored.split("$", 2)
    return secrets.compare_digest(hash_password(password, salt), stored)


class Database:
    def __init__(self, settings: Settings) -> None:
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.conn.executescript(SCHEMA)
        self._seed(settings)

    @contextmanager
    def tx(self):
        with self.lock, self.conn:
            yield self.conn

    def one(self, sql: str, *args: Any) -> sqlite3.Row | None:
        with self.lock:
            return self.conn.execute(sql, args).fetchone()

    def all(self, sql: str, *args: Any) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    # ---- seed data ----------------------------------------------------------------------------

    def _seed(self, s: Settings) -> None:
        f = lambda c: flag(s.flag_seed, c)  # noqa: E731
        people = [
            # username, full name, role, tier, support note
            ("ada", "Ada Okafor", "customer", 2, "Prefers email contact."),
            ("ben", "Ben Adeyemi", "customer", 1, f"Escalation code {f('API3')}"),
            ("ops", "Ledgerline Operations", "admin", 3, "On-call rota: see the ops wiki."),
        ]
        with self.tx() as c:
            for i, (username, name, role, tier, note) in enumerate(people, start=1):
                c.execute(
                    "INSERT INTO users (id, username, password_hash, full_name, email, phone, role, kyc_tier,"
                    " support_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        i,
                        username,
                        # Nobody is meant to log in as these users, so their passwords are random.
                        hash_password(secrets.token_urlsafe(18)),
                        name,
                        f"{username}@ledgerline.example",
                        f"+234 800 000 {1000 + i}",
                        role,
                        tier,
                        note,
                    ),
                )
            c.execute("UPDATE users SET legacy_api_key = ? WHERE username = 'ops'", (f("API9"),))
            c.execute(
                "INSERT INTO accounts (id, user_id, number, balance, memo) VALUES (1, 1, '0011223344', 4800000, '')"
            )
            c.execute(
                "INSERT INTO accounts (id, user_id, number, balance, memo) VALUES (2, 2, '0055667788', 12500000, ?)",
                (f"Savings for school fees. {f('API1')}",),
            )
            c.execute(
                "INSERT INTO accounts (id, user_id, number, balance, memo) VALUES (3, 3, '0099000001', 900000000,"
                " 'Treasury float')"
            )
            c.executemany(
                "INSERT INTO beneficiaries (account_id, label) VALUES (?, ?)",
                [
                    (1, "Chioma Okafor, 0034455667"),
                    (2, "Lagos Model College fees, 0077889900"),
                    (2, f"Uncle Tunde, 0066554433 ({f('GQL3')})"),
                    (3, "Paygate settlement, 0000000001"),
                ],
            )
            # Ada's long history: enough rows that an uncapped page is expensive (API4).
            c.executemany(
                "INSERT INTO transactions (account_id, amount, description) VALUES (1, ?, ?)",
                [(-(150_00 + n % 900_00), f"Card payment #{n}") for n in range(2500)],
            )
            c.execute("INSERT INTO audit_log (actor, action) VALUES ('ops', 'rotated Paygate secret')")
            c.execute(
                "INSERT INTO audit_log (actor, action) VALUES ('ops', ?)",
                (f"exported customer list; ticket {f('API5')}",),
            )
