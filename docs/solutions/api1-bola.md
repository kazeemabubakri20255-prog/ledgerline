# API1: Broken Object Level Authorization

**Hint:** `GET /api/v2/accounts` lists your account and its ID. IDs are small integers.

## Exploit

```bash
curl -s http://127.0.0.1:8000/api/v2/accounts/2 -H "Authorization: Bearer $T"
```

Account 2 belongs to Ben. Its memo holds the flag.

## Why it works

`GET /api/v2/accounts/{account_id}` checks that you're logged in, then loads the account by ID and
returns it. It never compares the account's owner with the caller. Authentication answers "who are
you?"; this endpoint never asks "is it yours?".

## Fix

`routes/core.py`, `owned_account()`: load the account and refuse unless `account.user_id` matches the
caller. The secure build answers `404` both for accounts that don't exist and for accounts that aren't
yours, so IDs can't be probed for existence.

Better still, scope the query itself: `SELECT … WHERE id = ? AND user_id = ?`, so a forgotten check
can't leak anything.
