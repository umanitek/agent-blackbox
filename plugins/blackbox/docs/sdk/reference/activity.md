<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# activity

Back to [the reference](README.md).

## `activity.recent`

`GET /api/v1/activity`

The activity trail, newest first, with its total: each hook event's time, agent, tool and call id, the hook's decision and its findings' titles — never a prompt, a tool's input or output, or a command (owner only).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | whole number | The most items to return (the engine caps it). |
| `cursor` | query | no | text | Where the previous page ended. |

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "at": 0,
      "decision": "",
      "event": "",
      "finding_count": 0,
      "findings": [
        {
          "title": ""
        }
      ],
      "tool": "",
      "tool_call_id": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```
