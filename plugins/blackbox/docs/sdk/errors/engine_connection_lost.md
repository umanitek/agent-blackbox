# `engine_connection_lost`

Error class: `EngineConnectionLost` (Python: `blackbox.errors.EngineConnectionLost`).

## What it means

Blackbox took the connection, then it ended before a whole answer came back. Blackbox may have stopped part way, or something cut the line.

## What to do

Do not treat it as "not running". A `check()` that hits this comes back as `block`. For a change, read the current state before you send it again: it may have been applied.
