# `engine_not_running`

Error class: `EngineNotRunning` (Python: `blackbox.errors.EngineNotRunning`).

## What it means

No Blackbox answered: nothing is listening on its port, another program that is not Blackbox answers there (a web page, another service), or no running Blackbox is recorded in its home folder. `why_not_running` (`whyNotRunning`) is `"another program"` in the second case. `connect()` does not raise this; a later call does when Blackbox is still not there.

## What to do

Start Blackbox (stop the other program first, if one has its port), or let your program carry on without it. A `check()` never raises this: it follows your `on_unavailable` choice instead ([Verdicts and failures](../concepts.md)).
