<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# findings

Back to [the reference](README.md).

## `findings.get`

`GET /api/v1/findings/{id}`

One finding.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Finding](records.md#finding)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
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
```

## `findings.local_graph`

`GET /api/v1/local-graph`

This machine's agent sessions for the Local graph tab, newest first: each one's events (model requests, tool calls, file accesses, package installs) and the threats each met, with no conversation text whatever the conversation-text switch says (each threat's occurrence is the id findings.occurrence reads it by); in sandbox mode the Playground's tests too, marked sandbox and never counted (owner only).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [LocalGraph](records.md#localgraph)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `sessions` | query | no | whole number | How many sessions, 1 to 200 (60 when not given). |

Example answer:

```json
{
  "sandbox": false,
  "session_count": 0,
  "sessions": [
    {
      "agent": "",
      "duration_ms": 0,
      "end": 0,
      "ended": false,
      "events": [
        {
          "at": 0,
          "duration_ms": 0,
          "ecosystem": "",
          "kind": "api",
          "mode": "",
          "model": "",
          "package": "",
          "path": "",
          "provider": "",
          "result_status": "",
          "threats": [
            {
              "at": 0,
              "category": "",
              "confirmed": false,
              "decision": "",
              "found_in": "",
              "identifier": "",
              "occurrence": "",
              "sandbox": false,
              "severity": "",
              "source": "",
              "title": "",
              "tool": ""
            }
          ],
          "tool": "",
          "tool_call_id": "",
          "version": ""
        }
      ],
      "id": "",
      "max_severity": "",
      "model": "",
      "sandbox": false,
      "short_id": "",
      "start": 0,
      "status": "active",
      "threat_count": 0,
      "tool_count": 0
    }
  ],
  "threat_count": 0
}
```

## `findings.occurrence`

`GET /api/v1/findings/occurrences/{id}`

One finding occurrence; with include=conversation, the conversation around it, while the person's conversation-text switch allows this caller (owner only, every read audited first, never cached).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [FindingConversation](records.md#findingconversation)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `include` | query | no | `conversation` | conversation: the conversation text too. |

Example answer:

```json
{
  "conversation": [
    {
      "role": "user",
      "text": ""
    }
  ],
  "finding": {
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
  },
  "included": false,
  "tool_input": "",
  "tool_result": "",
  "truncated": false
}
```

## `findings.recent`

`GET /api/v1/findings`

What Blackbox found, newest first (an agent sees only its own).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), the dashboard's read-only view, with less in each answer (viewer)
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
  "next_cursor": "",
  "total": 0
}
```

## `findings.watch`

`GET /api/v1/findings/occurrences/{id}/watch`

A watch rule pre-filled from one stored finding (the host or package it names), computed by the engine from what it stored: the page never sends the finding back.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [WatchSuggestion](records.md#watchsuggestion)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "kind": "",
  "note": "",
  "suggested": false,
  "value": ""
}
```
