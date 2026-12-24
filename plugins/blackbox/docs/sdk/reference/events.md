<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# events

Back to [the reference](README.md).

## `events.read`

`GET /api/v1/events`

Events after a cursor, in order; a gap event when some can no longer be read.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `cursor` | query | no | text | Where the previous page ended. |
| `kinds` | query | no | text | Comma-separated kinds to keep. |
| `wait` | query | no | number | Seconds to wait for the next event (at most 25). |

Example answer:

```json
{
  "items": [
    {
      "at": 0,
      "cursor": "",
      "gap_from": "",
      "gap_to": "",
      "kind": "finding",
      "outcome": "",
      "ref": "",
      "summary": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```
