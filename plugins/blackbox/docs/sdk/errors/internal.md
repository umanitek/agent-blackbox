# `internal`

Error class: `EngineError` (Python: `blackbox.errors.EngineError`).

Safe to retry as it is: no.

## What it means

Something went wrong inside Blackbox, or it sent an answer the client could not read.

## What to do

Try once more. If it happens again, report it with the `request_id` from the error.
