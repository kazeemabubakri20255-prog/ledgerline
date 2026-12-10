"""The lab's own plumbing: flags, settings, registration."""

from __future__ import annotations

import pytest

from ledgerline.config import WEAK_JWT_SECRET, from_env
from ledgerline.flags import CHALLENGES, flag, which


def test_every_flag_is_unique_and_recognised():
    flags = {c: flag("seed", c) for c in CHALLENGES}
    assert len(set(flags.values())) == 10
    for challenge, f in flags.items():
        assert which("seed", f) == challenge
        assert f.startswith(f"LL{{{challenge.lower()}_")


def test_flags_depend_on_the_seed():
    assert flag("a", "API1") != flag("b", "API1")
    assert which("b", flag("a", "API1")) is None


def test_flag_checker_endpoint(lab):
    ok = lab.client.post("/api/v2/lab/flags", json={"flag": lab.flag("API7")}).json()
    assert ok == {"correct": True, "challenge": "API7"}
    assert lab.client.post("/api/v2/lab/flags", json={"flag": "LL{nope}"}).json()["correct"] is False


def test_index_reports_the_mode(lab):
    assert lab.client.get("/").json()["mode"] == lab.settings.mode
    assert len(lab.client.get("/api/v2/lab/challenges").json()) == 10


def test_registration_validates_and_rejects_duplicates(lab):
    body = {"username": "player", "password": "another pw", "full_name": "X", "email": "x@lab.test"}
    assert lab.client.post("/api/v2/auth/register", json=body).status_code == 409
    assert lab.client.post("/api/v2/auth/register", json={**body, "username": "A!"}).status_code == 422
    assert (
        lab.client.post("/api/v2/auth/register", json={**body, "username": "new", "password": "short"}).status_code
        == 422
    )


def test_endpoints_need_a_token(lab):
    for path in ["/api/v2/users/me", "/api/v2/accounts", "/api/v2/accounts/1"]:
        assert lab.client.get(path).status_code == 401
    assert lab.client.get("/api/v2/users/me", headers=lab.h("not-a-jwt")).status_code == 401


def test_mode_must_be_known(monkeypatch):
    monkeypatch.setenv("LEDGERLINE_MODE", "insecure")
    with pytest.raises(SystemExit):
        from_env()


def test_secure_mode_never_uses_the_weak_key(monkeypatch):
    monkeypatch.setenv("LEDGERLINE_MODE", "secure")
    s = from_env()
    assert s.signing_key != WEAK_JWT_SECRET and len(s.signing_key) >= 32
