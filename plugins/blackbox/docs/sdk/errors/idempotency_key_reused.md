# `idempotency_key_reused`

Error class: `IdempotencyKeyReused` (Python: `blackbox.errors.IdempotencyKeyReused`), a kind of `InvalidRequest`.

Safe to retry as it is: no.

## What it means

The `Idempotency-Key` on this change was already sent with a different change: another body, or another operation.
One key names one change, so Blackbox did not apply this one.

## What to do

Use a new key for a new change. Reuse a key only to send the SAME change again, for example after the connection
dropped before the answer came (`with bb.idempotency_key(key):` in Python, `bb.withIdempotencyKey(key, ...)` in
TypeScript).
