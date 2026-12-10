from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ledgerline.app import create_app
from ledgerline.config import Settings
from ledgerline.flags import flag

SEED = "test-seed"
PAYGATE_SECRET = "paygate-test-secret"


class Lab:
    """A running app plus a registered player, in one mode."""

    def __init__(self, mode: str) -> None:
        self.settings = Settings(mode=mode, flag_seed=SEED, paygate_secret=PAYGATE_SECRET)
        self.app = create_app(self.settings)
        self.client = TestClient(self.app, raise_server_exceptions=False)
        r = self.client.post(
            "/api/v2/auth/register",
            json={"username": "player", "password": "correct horse", "full_name": "Player One", "email": "p@lab.test"},
        )
        assert r.status_code == 201, r.text
        self.account_number = r.json()["account_number"]
        self.token = self.login("player", "correct horse").json()["token"]

    @property
    def vulnerable(self) -> bool:
        return self.settings.vulnerable

    def login(self, username: str, password: str):
        return self.client.post("/api/v2/auth/login", json={"username": username, "password": password})

    def h(self, token: str | None = None) -> dict:
        return {"Authorization": f"Bearer {token or self.token}"}

    def flag(self, challenge: str) -> str:
        return flag(SEED, challenge)


@pytest.fixture
def vuln() -> Lab:
    return Lab("vulnerable")


@pytest.fixture
def secure() -> Lab:
    return Lab("secure")


@pytest.fixture(params=["vulnerable", "secure"])
def lab(request) -> Lab:
    return Lab(request.param)
