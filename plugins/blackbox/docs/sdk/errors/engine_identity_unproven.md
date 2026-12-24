# `engine_identity_unproven`

Error class: `EngineIdentityUnproven` (Python: `blackbox.errors.EngineIdentityUnproven`).

Safe to retry as it is: no.

## What it means

The program on Blackbox's port could not prove it is the Blackbox recorded in the home folder. The client did not send its key to it.

## What to do

Do not trust that port. Check what is running on it, and check `BLACKBOX_HOME` and `BLACKBOX_PORT` point at the Blackbox you mean.
