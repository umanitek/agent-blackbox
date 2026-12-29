<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# check

Back to [the reference](README.md).

## `check.run`

`POST /api/v1/check`

Judge one action before it runs: allow, flag, ask or block.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Takes:** [CheckRequest](records.md#checkrequest)
- **Answers:** [Verdict](records.md#verdict)

Example answer:

```json
{
  "ask_id": "",
  "checked": false,
  "decision": "allow",
  "doc_url": "",
  "findings": [
    {
      "advice": "",
      "after_install": false,
      "agent": "",
      "at": 0,
      "blocking": false,
      "category": "",
      "confirmed": false,
      "decision": "",
      "event": "",
      "evidence": "",
      "fields": {},
      "folder": "",
      "found_in": "",
      "host_agent": "",
      "id": "",
      "key": "",
      "kind": "",
      "matched": "",
      "occurrence": "",
      "project": "",
      "rank": 0,
      "rule": "",
      "session": "",
      "severity": "info",
      "source": "public",
      "tier": "verified",
      "title": "",
      "tool": "",
      "tool_call_id": ""
    }
  ],
  "message": "",
  "overridden": false,
  "reason": ""
}
```
