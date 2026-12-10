from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request

from ..config import Settings
from ..db import Database


@dataclass(frozen=True)
class Ctx:
    settings: Settings
    db: Database
    request: Request


def ctx(request: Request) -> Ctx:
    return Ctx(request.app.state.settings, request.app.state.db, request)
