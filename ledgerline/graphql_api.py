"""The GraphQL API, used by Ledgerline's (fictional) new mobile app. Three challenges live here.

GQL1 Introspection: the schema describes itself to anyone who asks, including `supportLookup`, a staff
     query the app never calls and that never checks who is calling. Turning introspection off is
     defence in depth; the real fix is the role check in the resolver.
GQL2 Batching: voucher guesses are rate limited per HTTP request, but one request can carry thousands
     of guesses as aliases (`a: redeemVoucher(...) b: redeemVoucher(...)`) or as a JSON array of
     operations. The fix counts every guess, wherever it sits.
GQL3 Nested BOLA: `account(id:)` checks ownership, like the fixed REST API. But `user(username:)
     { accounts }` reaches the same accounts through a different resolver that doesn't. Authorization
     has to sit on every path to the data, not on the entry point.

Secure mode also limits query depth, the number of fields one request may ask for, batch size and
query length, and hides "Did you mean ...?" field suggestions, which leak the schema even with
introspection off.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException
from graphql import (
    FieldNode,
    FragmentDefinitionNode,
    FragmentSpreadNode,
    GraphQLError,
    InlineFragmentNode,
    NoSchemaIntrospectionCustomRule,
    OperationDefinitionNode,
    SelectionSetNode,
    build_schema,
    execute_sync,
    parse,
    specified_rules,
    validate,
)

from . import auth
from .flags import flag
from .routes.deps import Ctx, ctx

SDL = '''
"""Ledgerline's GraphQL API, used by the mobile app."""
type Query {
  "The signed-in customer."
  me: User!
  "A customer's public profile."
  user(username: String!): User
  "One of your accounts."
  account(id: Int!): Account
  "Internal: look up a customer for a support ticket. Staff only."
  supportLookup(username: String!): SupportView
}

type Mutation {
  "Redeem a 4-digit Ledgerline gift voucher."
  redeemVoucher(code: String!): VoucherResult
}

type User {
  username: String!
  fullName: String!
  accounts: [Account!]!
}

type Account {
  id: Int!
  number: String!
  balance: Int!
  memo: String!
  "Saved payees. New in the mobile app; the REST API doesn't have them."
  beneficiaries: [String!]!
  owner: User!
}

type SupportView {
  username: String!
  email: String!
  phone: String!
  role: String!
  supportNote: String!
  ticketKey: String!
}

type VoucherResult {
  ok: Boolean!
  message: String!
  flag: String
}
'''

SCHEMA = build_schema(SDL)

# ---- limits -------------------------------------------------------------------------------------

VOUCHER_ATTEMPTS = 10  # per user, per window
VOUCHER_WINDOW_SECONDS = 60
VOUCHER_VALUE = 5_000_00  # kobo
MAX_BATCH = 5
MAX_DEPTH = 6
MAX_FIELDS = 100
MAX_QUERY_CHARS = 10_000
_SUGGESTION = re.compile(r"\s*Did you mean .*\?$")


def voucher_code(seed: str) -> str:
    """The install's one valid voucher: 4 digits, so 10,000 possibilities."""
    digest = hmac.new(seed.encode(), b"gift-voucher", hashlib.sha256).hexdigest()
    return f"{int(digest, 16) % 10_000:04d}"


class AttemptLimiter:
    """At most `limit` hits per user in a sliding window."""

    def __init__(self, limit: int = VOUCHER_ATTEMPTS, window: float = VOUCHER_WINDOW_SECONDS) -> None:
        self.limit, self.window = limit, window
        self.hits: dict[int, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, user_id: int) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits[user_id]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


@dataclass
class Request:
    """Context shared by every resolver in one HTTP request."""

    c: Ctx
    user: sqlite3.Row
    limiter: AttemptLimiter
    voucher_request_counted: bool = False
    voucher_request_allowed: bool = True
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def vulnerable(self) -> bool:
        return self.c.settings.vulnerable


# ---- resolvers ----------------------------------------------------------------------------------
# Objects are plain dicts. A value that's a function is called by graphql-core with (info, **args),
# so nested fields like User.accounts only run when a query asks for them.


def _user(r: Request, row: sqlite3.Row) -> dict:
    return {
        "username": row["username"],
        "fullName": row["full_name"],
        "accounts": lambda info: _accounts_of(r, row),
    }


def _account(r: Request, row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "number": row["number"],
        "balance": row["balance"],
        "memo": row["memo"],
        "beneficiaries": lambda info: [
            b["label"]
            for b in r.c.db.all("SELECT label FROM beneficiaries WHERE account_id = ? ORDER BY id", row["id"])
        ],
        "owner": lambda info: _user(r, r.c.db.one("SELECT * FROM users WHERE id = ?", row["user_id"])),
    }


def _accounts_of(r: Request, owner: sqlite3.Row) -> list[dict]:
    if not r.vulnerable and owner["id"] != r.user["id"]:
        # GQL3 fix: the same ownership rule as account(id:), on this path too.
        raise GraphQLError("You can only list your own accounts.")
    # GQL3 (vulnerable): reached through user(username:), this never asks whose accounts these are.
    return [_account(r, a) for a in r.c.db.all("SELECT * FROM accounts WHERE user_id = ? ORDER BY id", owner["id"])]


def _root(r: Request) -> dict:
    db = r.c.db

    def me(info) -> dict:
        return _user(r, r.user)

    def user(info, username: str) -> dict | None:
        row = db.one("SELECT * FROM users WHERE username = ?", username)
        return _user(r, row) if row else None

    def account(info, id: int) -> dict | None:
        row = db.one("SELECT * FROM accounts WHERE id = ?", id)
        # Checked in both modes: whoever wrote this copied the fixed REST endpoint.
        if row is None or row["user_id"] != r.user["id"]:
            return None
        return _account(r, row)

    def support_lookup(info, username: str) -> dict | None:
        if not r.vulnerable and r.user["role"] not in ("support", "admin"):
            # GQL1 fix: hiding the schema doesn't protect a query; checking the caller does.
            raise GraphQLError("Staff only.")
        row = db.one("SELECT * FROM users WHERE username = ?", username)
        if row is None:
            return None
        return {
            "username": row["username"],
            "email": row["email"],
            "phone": row["phone"],
            "role": row["role"],
            "supportNote": row["support_note"],
            "ticketKey": flag(r.c.settings.flag_seed, "GQL1"),
        }

    def redeem_voucher(info, code: str) -> dict:
        if r.vulnerable:
            # GQL2 (vulnerable): one HTTP request counts as one attempt, however many guesses it holds.
            if not r.voucher_request_counted:
                r.voucher_request_counted = True
                r.voucher_request_allowed = r.limiter.allow(r.user["id"])
            allowed = r.voucher_request_allowed
        else:
            # GQL2 fix: every guess counts, whether it came as an alias, in a batch or on its own.
            allowed = r.limiter.allow(r.user["id"])
        if not allowed:
            raise GraphQLError("Too many voucher attempts. Try again in a minute.")
        if code.strip() != voucher_code(r.c.settings.flag_seed):
            return {"ok": False, "message": "That voucher code isn't valid.", "flag": None}
        with db.tx() as conn:
            conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE id = (SELECT MIN(id) FROM accounts WHERE user_id = ?)",
                (VOUCHER_VALUE, r.user["id"]),
            )
        message = "Voucher redeemed: NGN 5,000 added."
        return {"ok": True, "message": message, "flag": flag(r.c.settings.flag_seed, "GQL2")}

    return {
        "me": me,
        "user": user,
        "account": account,
        "supportLookup": support_lookup,
        "redeemVoucher": redeem_voucher,
    }


# ---- query limits (secure mode) -----------------------------------------------------------------


def _measure(document) -> tuple[int, int]:
    """(deepest selection, total fields requested), following fragments."""
    fragments = {d.name.value: d for d in document.definitions if isinstance(d, FragmentDefinitionNode)}

    def walk(selection_set: SelectionSetNode | None, depth: int) -> tuple[int, int]:
        if selection_set is None:
            return depth, 0
        deepest, count = depth, 0
        for sel in selection_set.selections:
            if isinstance(sel, FieldNode):
                d, n = walk(sel.selection_set, depth + 1)
                deepest, count = max(deepest, d), count + 1 + n
            elif isinstance(sel, InlineFragmentNode):
                d, n = walk(sel.selection_set, depth)
                deepest, count = max(deepest, d), count + n
            elif isinstance(sel, FragmentSpreadNode) and sel.name.value in fragments:
                # Standard validation has already rejected fragment cycles.
                d, n = walk(fragments[sel.name.value].selection_set, depth)
                deepest, count = max(deepest, d), count + n
        return deepest, count

    deepest = total = 0
    for d in document.definitions:
        if isinstance(d, OperationDefinitionNode):
            depth, count = walk(d.selection_set, 0)
            deepest, total = max(deepest, depth), total + count
    return deepest, total


# ---- execution ----------------------------------------------------------------------------------


def _error(message: str) -> dict:
    return {"errors": [{"message": message}]}


def run_one(r: Request, op: Any) -> dict:
    if not isinstance(op, dict) or not isinstance(op.get("query"), str):
        return _error('Each operation needs a "query" string.')
    query: str = op["query"]
    variables = op.get("variables") if isinstance(op.get("variables"), dict) else None
    operation_name = op.get("operationName") if isinstance(op.get("operationName"), str) else None

    if not r.vulnerable and len(query) > MAX_QUERY_CHARS:
        return _error(f"Query too long (limit {MAX_QUERY_CHARS} characters).")
    try:
        document = parse(query)
    except GraphQLError as e:
        return {"errors": [e.formatted]}

    rules = list(specified_rules)
    if not r.vulnerable:
        rules.append(NoSchemaIntrospectionCustomRule)
    errors = validate(SCHEMA, document, rules)
    if errors:
        out = [e.formatted for e in errors]
        if not r.vulnerable:
            for e in out:
                e["message"] = _SUGGESTION.sub("", e["message"])
        return {"errors": out}

    if not r.vulnerable:
        depth, fields = _measure(document)
        if depth > MAX_DEPTH:
            return _error(f"Query too deep ({depth} levels, limit {MAX_DEPTH}).")
        if fields > MAX_FIELDS:
            return _error(f"Query asks for too much ({fields} fields, limit {MAX_FIELDS}).")

    result = execute_sync(
        SCHEMA,
        document,
        root_value=_root(r),
        context_value=r,
        variable_values=variables,
        operation_name=operation_name,
    )
    out: dict[str, Any] = {"data": result.data}
    if result.errors:
        out["errors"] = [e.formatted for e in result.errors]
    return out


router = APIRouter()


@router.post("/graphql", tags=["graphql"])
def graphql_endpoint(
    body: Annotated[Any, Body()],
    user: Annotated[sqlite3.Row, Depends(auth.current_user)],
    c: Ctx = Depends(ctx),
) -> Any:
    r = Request(c=c, user=user, limiter=c.request.app.state.voucher_limiter)
    if isinstance(body, list):
        # GQL2 (vulnerable): any number of operations in one request.
        if not c.settings.vulnerable and len(body) > MAX_BATCH:
            raise HTTPException(422, f"At most {MAX_BATCH} operations per batch.")
        return [run_one(r, op) for op in body]
    return run_one(r, body)
