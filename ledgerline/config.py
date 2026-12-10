"""Runtime settings. Everything comes from environment variables so Docker can set it."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from typing import Literal

Mode = Literal["vulnerable", "secure"]

# API2: the vulnerable build signs tokens with a short, guessable key that appears in
# common wordlists. The secure build uses a random 256-bit key unless one is supplied.
WEAK_JWT_SECRET = "secret"


@dataclass(frozen=True)
class Settings:
    mode: Mode = "vulnerable"
    # Seeds the flags, so a given install always shows the same flags.
    flag_seed: str = field(default_factory=lambda: secrets.token_hex(16))
    jwt_secret: str = ""
    # Shared secret between Ledgerline and the fictional "Paygate" payment provider (API10).
    paygate_secret: str = field(default_factory=lambda: secrets.token_hex(32))
    token_minutes: int = 60

    @property
    def vulnerable(self) -> bool:
        return self.mode == "vulnerable"

    @property
    def signing_key(self) -> str:
        if self.vulnerable:
            return WEAK_JWT_SECRET
        return self.jwt_secret or _RANDOM_KEY


_RANDOM_KEY = secrets.token_hex(32)


def from_env() -> Settings:
    mode = os.environ.get("LEDGERLINE_MODE", "vulnerable").strip().lower()
    if mode not in ("vulnerable", "secure"):
        raise SystemExit(f"LEDGERLINE_MODE must be 'vulnerable' or 'secure', not {mode!r}")
    kwargs: dict = {"mode": mode}
    if seed := os.environ.get("LEDGERLINE_FLAG_SEED"):
        kwargs["flag_seed"] = seed
    if key := os.environ.get("LEDGERLINE_JWT_SECRET"):
        kwargs["jwt_secret"] = key
    if paygate := os.environ.get("LEDGERLINE_PAYGATE_SECRET"):
        kwargs["paygate_secret"] = paygate
    return Settings(**kwargs)
