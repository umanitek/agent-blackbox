# `graph_unavailable`

Error class: `EngineError` (Python: `blackbox.errors.EngineError`).

Safe to retry as it is: yes.

## What it means

Blackbox could not reach its threat graph just now (for example while it updates).

## What to do

Try again in a moment. Checks go on, but a listed address, file hash or wallet can pass without a finding
until the graph answers, and packages are reported as not checked.
