# `not_authorized`

Error class: `NotAuthorized` (Python: `blackbox.errors.NotAuthorized`).

Safe to retry as it is: no.

## What it means

This call needs a credential that this program does not have, or Blackbox no longer accepts its key.

If the message says Blackbox could not read which program started this one, the key was right. Blackbox accepts the owner key only from a program it can tell apart from an agent's, and it could not do that here. It also records a high finding, because an agent holding the key could look the same.

## What to do

If Blackbox restarted, the client already re-read the key once. Otherwise this program is running as code an agent runs, which cannot make this call ([Connect](../connect.md)).

If Blackbox could not read which program started yours, and you started it directly over SSH, start it from a shell that stays open:

```bash
ssh host 'python3 program.py; exit $?'
```
