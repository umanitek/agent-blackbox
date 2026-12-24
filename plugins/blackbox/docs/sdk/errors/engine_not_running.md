# `engine_not_running`

Error class: `EngineNotRunning` (Python: `blackbox.errors.EngineNotRunning`).

## What it means

No Blackbox answered: nothing is listening on its port, or no running Blackbox is recorded in its home folder. `connect()` does not raise this; a later call does when Blackbox is still not there.

## What to do

Start Blackbox, or let your program carry on without it. A `check()` never raises this: it follows your `on_unavailable` choice instead ([Verdicts and failures](../concepts.md)).
