# API8: Security Misconfiguration

**Hint:** Ask for an account statement in a format nobody implemented. Then look at the response
headers when you send an `Origin` header.

## Exploit

```bash
curl -s "http://127.0.0.1:8000/api/v2/accounts/<your account id>/statement?format=pdf" -H "Authorization: Bearer $T"
curl -si http://127.0.0.1:8000/api/v2/lab/challenges -H 'Origin: https://evil.example' | grep -i access-control
```

The error response contains a full stack trace and a `debug` block with the flag. The CORS headers
reflect any origin and allow credentials, so any website could call the API as a logged-in visitor.

### In a browser

The CORS half only matters when a browser attaches credentials by itself, which is what the wallet's
session cookie does:

1. Sign in to the wallet at `http://127.0.0.1:8000/app/`.
2. In the same browser, open the attacker page at `http://127.0.0.1:9000/` (`docker compose up`
   starts it, or run `python -m ledgerline.attacker`).
3. The attacker page calls the API with `fetch(…, { credentials: "include" })`. The browser sends your
   session cookie; the two origins differ only by port, so they count as the same *site* and even a
   `SameSite` cookie goes along. Because the API answers with your origin in
   `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`, the browser hands the
   response to the attacker's script, which shows your name and balance.

Against the secure build (port 8001, `?target=http://127.0.0.1:8001`), the cookie is still sent, but
without CORS headers the browser refuses to give the response to the page. `scripts/browser_check.py`
runs both cases in Chromium.

## Why it works

Development conveniences (verbose errors, permissive CORS) were never switched off. Stack traces map
out the code and libraries; reflected origins with credentials undo the browser's same-origin policy.

## Fix

`app.py`: the error handler returns a generic message in secure mode, and no CORS middleware is
installed. If browsers on other origins need access, allow a fixed list of origins, never a pattern.

Cookies also need CSRF protection, because the browser attaches them to requests other sites trigger,
readable or not. In secure mode every state-changing request that authenticates with the session
cookie must carry the `X-Ledgerline-CSRF` header matching the `ll_csrf` cookie (`auth.py`), which a page
on another origin can't read. `SameSite=Strict` alone wouldn't help here, because the attacker page is
on the same site.
