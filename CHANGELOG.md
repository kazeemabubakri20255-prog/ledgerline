# Changelog

All notable changes to Ledgerline. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

## 0.2.0 - 2026-12-11

### Added

- **A wallet web page** at `/app/` that signs in with an HttpOnly session cookie, shows your accounts and
  redeems the coupon. It has a strict Content-Security-Policy in both modes.
- **The API8 attacker page** (`python -m ledgerline.attacker`, port 9000, and a compose service): another
  origin that reads a signed-in user's wallet when CORS trusts every origin.
- **CSRF protection in secure mode**: state-changing requests authenticated by the session cookie need an
  `X-Ledgerline-CSRF` header matching the `ll_csrf` cookie. Bearer-token requests are unaffected.
- `scripts/browser_check.py` and a CI job that run the CORS attack in real Chromium: stolen from the
  vulnerable build, blocked by the secure one.

## 0.1.0 - 2026-12-10

### Added

- A fictional wallet API with ten challenges, one for each OWASP API Security Top 10 (2023) risk,
  each with a flag derived from a per-install seed and a flag checker.
- `vulnerable` and `secure` modes in one codebase, with each fix next to the vulnerability it closes.
- Tests that run every exploit against both modes, plus a Docker job in CI that exploits the running
  containers over HTTP.
- Docker image running as a non-root user, and a compose file that starts both modes on `127.0.0.1`.
- Write-ups for every challenge in `docs/solutions/`.
