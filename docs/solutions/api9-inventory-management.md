# API9: Improper Inventory Management

**Hint:** The API is on version 2. What happened to version 1?

## Exploit

```bash
curl -s http://127.0.0.1:8000/api/v1/users/ops
```

No token needed. The old endpoint returns the whole user row, including a legacy API key that is the
flag.

## Why it works

v1 was written before authentication existed and was left running when v2 replaced it. It's
missing from the docs people read, but not from the server.

## Fix

`routes/business.py`, `v1_user()`: retired versions answer `410 Gone`. Keep an inventory of every
deployed version and endpoint, and switch old ones off rather than just leaving them out of the docs.
