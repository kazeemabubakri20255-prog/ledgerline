"""The three GraphQL challenges: each exploit works against vulnerable mode and fails against secure mode."""

from __future__ import annotations

import json

from ledgerline.graphql_api import MAX_BATCH, VOUCHER_ATTEMPTS, voucher_code

from .conftest import SEED, Lab

INTROSPECTION = "{ __schema { queryType { fields { name description } } } }"


def redeem(code: str, fields: str = "ok flag") -> str:
    return 'mutation { redeemVoucher(code: "' + code + '") { ' + fields + " } }"


def gql(lab: Lab, query: str, variables: dict | None = None, token: str | None = None) -> dict:
    r = lab.client.post("/graphql", json={"query": query, "variables": variables}, headers=lab.h(token))
    assert r.status_code == 200, r.text
    return r.json()


def messages(result: dict) -> list[str]:
    return [e["message"] for e in result.get("errors", [])]


def test_graphql_needs_a_login(lab):
    assert lab.client.post("/graphql", json={"query": "{ me { username } }"}).status_code == 401


def test_ordinary_queries_work(lab):
    data = gql(lab, "{ me { username accounts { number balance beneficiaries } } }")["data"]
    assert data["me"] == {
        "username": "player",
        "accounts": [{"number": lab.account_number, "balance": 0, "beneficiaries": []}],
    }


# ---- GQL1: introspection and the staff query ---------------------------------------------------


def test_gql1_introspection_reveals_the_staff_query(vuln):
    fields = gql(vuln, INTROSPECTION)["data"]["__schema"]["queryType"]["fields"]
    assert "supportLookup" in {f["name"] for f in fields}


def test_gql1_anyone_can_call_the_staff_query(vuln):
    data = gql(vuln, '{ supportLookup(username: "ben") { email supportNote ticketKey } }')["data"]
    assert data["supportLookup"]["ticketKey"] == vuln.flag("GQL1")


def test_gql1_secure_refuses_introspection_and_checks_the_role(secure):
    assert any("introspection" in m.lower() for m in messages(gql(secure, INTROSPECTION)))
    result = gql(secure, '{ supportLookup(username: "ben") { ticketKey } }')
    assert result["data"] == {"supportLookup": None}
    assert messages(result) == ["Staff only."]
    assert secure.flag("GQL1") not in json.dumps(result)


def test_gql1_staff_can_still_use_it_in_secure_mode(secure):
    with secure.app.state.db.tx() as conn:
        conn.execute("UPDATE users SET role = 'support' WHERE username = 'player'")
    data = gql(secure, '{ supportLookup(username: "ada") { email role } }')["data"]
    assert data["supportLookup"] == {"email": "ada@ledgerline.example", "role": "customer"}


def test_gql1_field_suggestions_are_hidden_in_secure_mode(vuln, secure):
    typo = '{ supportLookp(username: "ben") { email } }'
    assert any("Did you mean 'supportLookup'" in m for m in messages(gql(vuln, typo)))
    assert not any("Did you mean" in m for m in messages(gql(secure, typo)))


# ---- GQL2: batching past the voucher rate limit ------------------------------------------------


def aliased_guesses(codes: list[str]) -> str:
    return "mutation {" + " ".join(f'g{c}: redeemVoucher(code: "{c}") {{ ok flag }}' for c in codes) + "}"


def test_gql2_the_right_code_works_in_both_modes(lab):
    result = gql(lab, redeem(voucher_code(SEED)))
    assert result["data"]["redeemVoucher"] == {"ok": True, "flag": lab.flag("GQL2")}


def test_gql2_plain_requests_are_rate_limited(lab):
    wrong = "0000" if voucher_code(SEED) != "0000" else "0001"
    query = redeem(wrong, "ok")
    for _ in range(VOUCHER_ATTEMPTS):
        assert gql(lab, query)["data"]["redeemVoucher"]["ok"] is False
    assert messages(gql(lab, query)) == ["Too many voucher attempts. Try again in a minute."]


def test_gql2_aliases_try_every_code_in_one_request(vuln):
    result = gql(vuln, aliased_guesses([f"{n:04d}" for n in range(10_000)]))
    winners = [v for v in result["data"].values() if v["ok"]]
    assert winners == [{"ok": True, "flag": vuln.flag("GQL2")}]


def test_gql2_a_json_batch_counts_as_one_request(vuln):
    codes = [f"{n:04d}" for n in range(50)] + [voucher_code(SEED)]
    batch = [{"query": redeem(c)} for c in codes]
    results = vuln.client.post("/graphql", json=batch, headers=vuln.h()).json()
    assert len(results) == len(codes)
    assert results[-1]["data"]["redeemVoucher"]["flag"] == vuln.flag("GQL2")


def test_gql2_secure_counts_every_guess(secure):
    right = voucher_code(SEED)
    codes = [c for c in (f"{n:04d}" for n in range(30)) if c != right][:15] + [right]
    result = gql(secure, aliased_guesses(codes))
    assert sum(1 for v in result["data"].values() if v is not None) == VOUCHER_ATTEMPTS
    assert secure.flag("GQL2") not in json.dumps(result)


def test_gql2_secure_limits_batches_and_query_size(secure):
    batch = [{"query": "{ me { username } }"}] * (MAX_BATCH + 1)
    assert secure.client.post("/graphql", json=batch, headers=secure.h()).status_code == 422
    result = gql(secure, aliased_guesses([f"{n:04d}" for n in range(10_000)]))
    assert messages(result) == ["Query too long (limit 10000 characters)."]


# ---- GQL3: authorization missing on a nested path ----------------------------------------------

NESTED = '{ user(username: "ben") { accounts { number memo beneficiaries } } }'


def test_gql3_the_direct_path_is_checked_in_both_modes(lab):
    assert gql(lab, "{ account(id: 2) { number memo } }")["data"] == {"account": None}


def test_gql3_the_nested_path_leaks_other_peoples_accounts(vuln):
    accounts = gql(vuln, NESTED)["data"]["user"]["accounts"]
    assert accounts[0]["number"] == "0055667788"
    assert any(vuln.flag("GQL3") in b for b in accounts[0]["beneficiaries"])


def test_gql3_secure_checks_ownership_on_the_nested_path(secure):
    result = gql(secure, NESTED)
    assert messages(result) == ["You can only list your own accounts."]
    assert secure.flag("GQL3") not in json.dumps(result)
    # Public profile fields are still fine.
    assert gql(secure, '{ user(username: "ben") { fullName } }')["data"] == {"user": {"fullName": "Ben Adeyemi"}}


# ---- query cost limits -------------------------------------------------------------------------

DEEP = "{ me { accounts { owner { accounts { owner { accounts { owner { username } } } } } } } }"


def test_deep_queries_run_in_vulnerable_mode_and_are_refused_in_secure(vuln, secure):
    assert "errors" not in gql(vuln, DEEP)
    assert messages(gql(secure, DEEP)) == ["Query too deep (8 levels, limit 6)."]


def test_fragments_count_towards_depth(secure):
    query = """
      query { me { ...A } }
      fragment A on User { accounts { owner { accounts { owner { accounts { number } } } } } }
    """
    assert messages(gql(secure, query)) == ["Query too deep (7 levels, limit 6)."]


def test_malformed_requests_get_graphql_errors(lab):
    r = lab.client.post("/graphql", json={"nope": 1}, headers=lab.h())
    assert r.json() == {"errors": [{"message": 'Each operation needs a "query" string.'}]}
    assert "Syntax Error" in messages(gql(lab, "{ me { "))[0]
