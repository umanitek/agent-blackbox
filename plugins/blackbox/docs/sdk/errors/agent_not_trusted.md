# `agent_not_trusted`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

The agent name your program used (`custom:<name>`, from `bb.agent(name)`) belongs to a different program, or has not been registered yet. Blackbox does not trust that name for this program.

## What to do

If the name is new, [register it](../protect-your-agent.md#first-register-the-name): your bot's own file makes one check under it with the owner's client, `blackbox.connect()`.

If your bot was registered but is now started with another file as an argument, that counts as another program: start it as you registered it, or pass the file as `--config=config.json`. To register it with the file, the person first frees the name (below); then run `python bot.py config.json --register`.

If the name belongs to another program, use a name of your own. If this is your program and it moved, the person can free the name, so that you can register it again, with `blackbox forget-agent` (or `bb.agents.forget(...)` from their own program); that waits for their yes.
