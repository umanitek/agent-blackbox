# `graph_unavailable`

Error class: `EngineError` (Python: `blackbox.errors.EngineError`).

Safe to retry as it is: yes.

## What it means

Blackbox could not reach its threat graph just now (for example while it updates).

## What to do

Try again in a moment. Checks keep working from the rules Blackbox already has.
