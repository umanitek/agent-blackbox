# `approval_expired`

Error class: `ApprovalExpired` (Python: `blackbox.errors.ApprovalExpired`).

Safe to retry as it is: no.

## What it means

Nobody answered a change that was waiting for the person, and it expired.

## What to do

Send the change again when the person is there to answer it.
