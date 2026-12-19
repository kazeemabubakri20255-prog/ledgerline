# Solutions

Spoilers. Each write-up has a hint first, then the exploit, why it works, and the fix.

All examples assume the vulnerable lab on `http://127.0.0.1:8000`, a registered user, and a token in `$T`:

```bash
T=$(curl -s -X POST http://127.0.0.1:8000/api/v2/auth/login -H 'Content-Type: application/json' \
  -d '{"username": "you", "password": "a long password"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
```

| Challenge | Write-up |
| --- | --- |
| API1 Broken Object Level Authorization | [api1-bola.md](api1-bola.md) |
| API2 Broken Authentication | [api2-broken-authentication.md](api2-broken-authentication.md) |
| API3 Broken Object Property Level Authorization | [api3-property-level-authorization.md](api3-property-level-authorization.md) |
| API4 Unrestricted Resource Consumption | [api4-resource-consumption.md](api4-resource-consumption.md) |
| API5 Broken Function Level Authorization | [api5-function-level-authorization.md](api5-function-level-authorization.md) |
| API6 Unrestricted Access to Sensitive Business Flows | [api6-business-flows.md](api6-business-flows.md) |
| API7 Server Side Request Forgery | [api7-ssrf.md](api7-ssrf.md) |
| API8 Security Misconfiguration | [api8-misconfiguration.md](api8-misconfiguration.md) |
| API9 Improper Inventory Management | [api9-inventory-management.md](api9-inventory-management.md) |
| API10 Unsafe Consumption of APIs | [api10-unsafe-consumption.md](api10-unsafe-consumption.md) |
| GQL1 Introspection reveals an unprotected staff query | [gql1-introspection.md](gql1-introspection.md) |
| GQL2 Batching defeats a rate limit | [gql2-batching.md](gql2-batching.md) |
| GQL3 Authorization missing on a nested path | [gql3-nested-bola.md](gql3-nested-bola.md) |

The tests in [`tests/test_challenges.py`](../../tests/test_challenges.py) run every REST exploit below against both modes, and
[`tests/test_graphql.py`](../../tests/test_graphql.py) the GraphQL ones.
