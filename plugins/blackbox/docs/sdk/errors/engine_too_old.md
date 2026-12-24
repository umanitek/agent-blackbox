# `engine_too_old`

Error class: `EngineTooOld` (Python: `blackbox.errors.EngineTooOld`).

Safe to retry as it is: no.

## What it means

Blackbox is older than this SDK needs. The message names the version the SDK needs and, when Blackbox
reports one, its own. A Blackbox from before the SDK's API serves no `/api/v1` at all and refuses the client's
first request outright; the client names that `engine_too_old` too, never a bare refusal.

## What to do

Update Blackbox to the version the message names (the release this SDK ships in, or newer).
