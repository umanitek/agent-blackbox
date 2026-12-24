# `caller_unverified`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

Blackbox could not tell which program is asking, or whether it is the person's own or one an agent started, because it could not read where the program came from (its parent processes, or the script it runs). So it does not let the program use this: an agent name bound to a program, or conversation text.

## What to do

Run the change from a program the person started themselves, outside any agent's session (for example their terminal). If it uses a custom agent name, run it as the script the name was registered for.
