# Changelog

All notable changes to Ledgerline. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

## 0.1.0 - 2026-12-10

### Added

- A fictional wallet API with ten challenges, one for each OWASP API Security Top 10 (2023) risk,
  each with a flag derived from a per-install seed and a flag checker.
- `vulnerable` and `secure` modes in one codebase, with each fix next to the vulnerability it closes.
- Tests that run every exploit against both modes, plus a Docker job in CI that exploits the running
  containers over HTTP.
- Docker image running as a non-root user, and a compose file that starts both modes on `127.0.0.1`.
- Write-ups for every challenge in `docs/solutions/`.
