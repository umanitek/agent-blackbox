<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# jobs

Back to [the reference](README.md).

## `jobs.get`

`GET /api/v1/jobs/{id}`

How a long call is going.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Job](records.md#job)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "error_code": "",
  "finished_at": 0,
  "id": "",
  "kind": "",
  "message": "",
  "progress": 0,
  "started_at": 0,
  "state": "running"
}
```
