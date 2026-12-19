"""One flag per challenge, derived from the install's seed so they can be checked without a list."""

from __future__ import annotations

import hashlib
import hmac

CHALLENGES = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
    "GQL1": "GraphQL: Introspection Reveals an Unprotected Staff Query",
    "GQL2": "GraphQL: Batching Defeats a Rate Limit",
    "GQL3": "GraphQL: Object Level Authorization Missing on a Nested Path",
}


def flag(seed: str, challenge: str) -> str:
    if challenge not in CHALLENGES:
        raise KeyError(challenge)
    digest = hmac.new(seed.encode(), challenge.encode(), hashlib.sha256).hexdigest()[:20]
    return f"LL{{{challenge.lower()}_{digest}}}"


def which(seed: str, candidate: str) -> str | None:
    """The challenge a submitted flag belongs to, or None. Constant-time per comparison."""
    candidate = candidate.strip()
    for challenge in CHALLENGES:
        if hmac.compare_digest(flag(seed, challenge), candidate):
            return challenge
    return None
