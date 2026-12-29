<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# hooks

Back to [the reference](README.md).

## `hooks.event`

`POST /api/v1/hooks/event`

An agent hook's event, from the hook runner: judged, and recorded as that agent's when its own runner sent it (the runner proves the engine, and judges the call itself when the engine does not answer in time).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Answers:** [HookAnswer](records.md#hookanswer)

Example answer:

```json
{
  "decision": "",
  "message": "",
  "note": "",
  "recorded": false
}
```
