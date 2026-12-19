# Ledgerline

[![CI](https://github.com/kazeemabubakri20255-prog/ledgerline/actions/workflows/ci.yml/badge.svg)](https://github.com/kazeemabubakri20255-prog/ledgerline/actions/workflows/ci.yml)

A deliberately vulnerable API for a fictional digital wallet, built to practise the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).
Each of the ten risks is one challenge with a flag to find, and a GraphQL API adds three
GraphQL-specific challenges.

Every vulnerability has a fix in the same codebase. Run the lab in `secure` mode and the same
exploits fail, so you can compare the broken and fixed code side by side. The test suite proves
both: every exploit succeeds against `vulnerable` and is refused by `secure`.

> **Local use only.** Ledgerline is insecure on purpose: it leaks data, accepts forged tokens and
> makes requests on your behalf. It binds to `127.0.0.1` by default. Never deploy it to a server or
> expose it to a network.

## Run it

With Docker (both modes, side by side):

```bash
git clone https://github.com/kazeemabubakri20255-prog/ledgerline
cd ledgerline
docker compose up --build
# vulnerable: http://127.0.0.1:8000   secure: http://127.0.0.1:8001   attacker page: http://127.0.0.1:9000
```

Or with Python 3.11+:

```bash
pip install .
ledgerline                              # vulnerable mode on 127.0.0.1:8000
LEDGERLINE_MODE=secure ledgerline       # secure mode
```

Interactive API docs are at `/docs`, and a small wallet web page is at `/app/` (it signs in with a session
cookie). Start by registering yourself:

```bash
curl -X POST http://127.0.0.1:8000/api/v2/auth/register -H 'Content-Type: application/json' \
  -d '{"username": "you", "password": "a long password", "full_name": "You", "email": "you@lab.test"}'
curl -X POST http://127.0.0.1:8000/api/v2/auth/login -H 'Content-Type: application/json' \
  -d '{"username": "you", "password": "a long password"}'
```

## The challenges

Flags look like `LL{api1_…}`. Check one with `POST /api/v2/lab/flags` and `{"flag": "..."}`.

| # | Risk | Where to look |
| --- | --- | --- |
| API1 | Broken Object Level Authorization | Other people's accounts |
| API2 | Broken Authentication | How login tokens are signed, and what happens after many wrong passwords |
| API3 | Broken Object Property Level Authorization | User profiles: what they return, and what you can change about yourself |
| API4 | Unrestricted Resource Consumption | Transaction history page sizes |
| API5 | Broken Function Level Authorization | Endpoints meant for admins |
| API6 | Unrestricted Access to Sensitive Business Flows | The welcome coupon |
| API7 | Server Side Request Forgery | Setting an avatar from a URL |
| API8 | Security Misconfiguration | What errors and browsers are told |
| API9 | Improper Inventory Management | Versions of the API nobody switched off |
| API10 | Unsafe Consumption of APIs | Payment notifications from Paygate, the fictional payment provider |

### GraphQL

The (fictional) mobile app talks to `POST /graphql` with the same login token. The challenges there are
about the ways GraphQL differs from REST:

| # | Risk | Where to look |
| --- | --- | --- |
| GQL1 | Introspection reveals an unprotected staff query | What the API says about itself |
| GQL2 | Batching defeats a rate limit | Gift vouchers: 4 digits, 10 tries a minute |
| GQL3 | Object level authorization missing on a nested path | `account(id:)` is checked. Is every way to an account? |

```bash
curl -s http://127.0.0.1:8000/graphql -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"query": "{ me { username accounts { number balance } } }"}'
```

In secure mode GraphQL also refuses introspection, hides "Did you mean ...?" suggestions and limits
query depth (6), fields per query (100), batch size (5) and query length.

Hints and full write-ups, with the exploit, why it works and the fix, are in
[`docs/solutions/`](docs/solutions/). They're spoilers: try first.

Seeded users are `ada`, `ben` and `ops` (the operations account). Their passwords are random on
every start, so you won't find them by guessing. Everything resets when the app restarts.

## How the code is laid out

Each fix sits next to the vulnerability it closes, behind `settings.vulnerable`, with a comment
naming the risk. Search for `API7` to find both halves of the SSRF challenge, for example.

```
ledgerline/
  app.py              app factory, error handling (API8), CORS (API8), flag checker
  auth.py             tokens, login (API2), session cookies and CSRF checks
  web/                the wallet page (/app/)
  attacker/           the API8 attacker page, served on another origin
  routes/core.py      registration, profiles (API3), accounts (API1), history (API4)
  routes/business.py  admin (API5), coupons (API6), avatars (API7), v1 (API9), webhooks (API10)
  graphql_api.py      the GraphQL API (GQL1-GQL3) and its query limits
  db.py               in-memory SQLite and fictional seed data
  flags.py            flags derived from a per-install seed
tests/                one test per exploit, in each mode
scripts/              browser_check.py: the API8 attack in real Chromium
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `LEDGERLINE_MODE` | `vulnerable` | `vulnerable` or `secure` |
| `LEDGERLINE_HOST` | `127.0.0.1` | Interface to listen on |
| `LEDGERLINE_PORT` | `8000` | Port |
| `LEDGERLINE_FLAG_SEED` | random | Set it to keep the same flags across restarts |
| `LEDGERLINE_JWT_SECRET` | random | Signing key in secure mode (vulnerable mode always uses its weak key) |
| `LEDGERLINE_PAYGATE_SECRET` | random | Shared secret for signed Paygate webhooks |

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

## Limits

- Each challenge shows one realistic way a risk appears, not every variant of it.
- The secure mode fixes what the challenges exercise. It isn't a complete hardening guide: there's no
  rate limiting outside login, no audit logging and no HTTPS, for example.
- The SSRF fix checks the address a hostname resolves to before connecting, but doesn't pin that
  address for the connection, so DNS rebinding is out of scope. The write-up says how to close it.

## License

MIT. All people, companies and data in the lab are fictional.
