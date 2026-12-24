# `invalid_request`

Error class: `InvalidRequest` (Python: `blackbox.errors.InvalidRequest`).

Safe to retry as it is: no.

## What it means

Blackbox could not use what was sent: a missing or wrong field, or a value it does not accept.

## What to do

Read the `message`: it names what was wrong. Fix the call before sending it again.
