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

## Why it works

Development conveniences (verbose errors, permissive CORS) were never switched off. Stack traces map
out the code and libraries; reflected origins with credentials undo the browser's same-origin policy.

## Fix

`app.py`: the error handler returns a generic message in secure mode, and no CORS middleware is
installed. If browsers on other origins need access, allow a fixed list of origins, never a pattern.
