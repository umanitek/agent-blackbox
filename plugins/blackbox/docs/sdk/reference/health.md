<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# health

Back to [the reference](README.md).

## `health.get`

`GET /api/v1/health`

Whether the engine is on, what it serves and where its home is.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Health](records.md#health)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `nonce` | query | no | text | A fresh challenge; the answer's proof signs it with the owner key. |

Example answer:

```json
{
  "api": "",
  "engine_version": "",
  "home": "",
  "instance_id": "",
  "proof": "",
  "state": "on"
}
```
