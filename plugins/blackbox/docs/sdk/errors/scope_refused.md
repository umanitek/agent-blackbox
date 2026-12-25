# `scope_refused`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

This program's scope may not make this call. For example, code an agent runs may only check, ask and read about itself.

## What to do

Make the call from the person's own program instead, or ask for the permission with `bb.permissions.asks.request(...)`.
