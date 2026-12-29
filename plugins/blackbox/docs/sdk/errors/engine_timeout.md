# `engine_timeout`

Error class: `EngineTimeout` (Python: `blackbox.errors.EngineTimeout`).

## What it means

Blackbox was reached but did not answer in time.

## What to do

Reads are already retried for you (`read_retries`). For a slow machine, pass a longer `timeout` to `connect()`. A `check()` that times out comes back as `block`, not as this error.
