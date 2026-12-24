# `agent_not_trusted`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

The agent name your program used (`custom:<name>`, from `bb.agent(name)`) belongs to a different program, or has not been registered yet. Blackbox does not trust that name for this program.

## What to do

Use a name of your own. If this is your program and it moved or changed, the person can re-trust the name with `blackbox forget-agent` (or `bb.agents.forget(...)` from their own program); that waits for their yes.
