<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# agents

Back to [the reference](README.md).

## `agents.attach_coverage`

`GET /api/v1/agents/attach-coverage`

Whether new agents are protected automatically, each agent Blackbox does not protect (never one the person switched off) and the recent automatic protections.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AgentAttachCoverage](records.md#agentattachcoverage)

Example answer:

```json
{
  "auto_attach": false,
  "recent": [
    {
      "at": 0,
      "kind": "",
      "label": "",
      "seq": 0,
      "target": ""
    }
  ],
  "unprotected": [
    {
      "at": 0,
      "kind": "",
      "label": "",
      "seq": 0,
      "target": ""
    }
  ]
}
```

## `agents.connected`

`GET /api/v1/agents/connected`

The Connected agents strip: one card per protected agent — whether it is active, its findings, whether it is the Hermes home Blackbox runs in.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "active": false,
      "blackbox_host": false,
      "dashboard_managed": false,
      "findings": 0,
      "folder": "",
      "kind": "",
      "label": "",
      "local": false
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.coverage`

`GET /api/v1/agents/coverage`

Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no Blackbox session now, its hook config, recent sessions and trust step.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "config": "",
      "detail": "",
      "events": 0,
      "last_event": 0,
      "name": "",
      "sandboxed": false,
      "sessions": [
        {
          "blocked": 0,
          "ended": false,
          "events": 0,
          "first": 0,
          "folder": "",
          "id": "",
          "last": 0,
          "sandboxed": false,
          "too_late": 0,
          "tools": 0
        }
      ],
      "state": "",
      "trust_note": "",
      "unprotected_runs": 0
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.forget`

`POST /api/v1/agents/{id}/forget`

Re-trust a developer's own agent (custom:<name>): forget which program its name is bound to, so the next use from the person's own program binds it again (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Answers:** [Agent](records.md#agent)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "custom": false,
  "folder": "",
  "id": "",
  "installed": false,
  "kind": "",
  "name": "",
  "protected": false,
  "reason": ""
}
```

## `agents.history_facets`

`GET /api/v1/agents/history/facets`

The agents and project folders a history view of one kind offers to narrow by.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AgentHistoryFacets](records.md#agenthistoryfacets)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `kind` | query | no | `session` \| `sub-agent` | session (the default) or sub-agent. |

Example answer:

```json
{
  "agents": [
    {
      "id": "",
      "name": ""
    }
  ],
  "projects": [
    ""
  ]
}
```

## `agents.instance`

`GET /api/v1/agents/instances/{id}`

One agent session or sub-agent (an agent: only its own instance).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AgentInstance](records.md#agentinstance)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "agent": "",
  "agent_name": "",
  "checked": 0,
  "cwd": "",
  "end_reason": "",
  "ended": 0,
  "events": 0,
  "flagged": 0,
  "id": "",
  "kind": "session",
  "last": 0,
  "last_action": "",
  "latest_action": {
    "at": 0,
    "entry_id": "",
    "kind": "",
    "late": false,
    "reason": "",
    "tool": "",
    "verdict": "",
    "what": ""
  },
  "launch": "",
  "model": "",
  "parent": "",
  "pid": 0,
  "profile": "",
  "project": "",
  "prompts": 0,
  "protection": "sandboxed",
  "protection_label": "",
  "refused": 0,
  "root": false,
  "root_note": "",
  "started": 0,
  "status": "live",
  "sub_agents": [
    ""
  ],
  "task": "",
  "too_late": 0,
  "type": "",
  "waiting": "",
  "waiting_for": ""
}
```

## `agents.instance_actions`

`GET /api/v1/agents/instances/{id}/actions`

An instance's timeline, oldest first, a page at a time: what it did and Blackbox's verdict, never a prompt's text (an agent: only its own instance).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `limit` | query | no | whole number | The most items to return (the engine caps it). |
| `cursor` | query | no | text | Where the previous page ended. |

Example answer:

```json
{
  "items": [
    {
      "at": 0,
      "entry_id": "",
      "kind": "",
      "late": false,
      "reason": "",
      "tool": "",
      "verdict": "",
      "what": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.instances`

`GET /api/v1/agents/instances`

The agent sessions running now (state=live, the default) or ended (state=ended, newest first, a page at a time); an agent sees only its own instance.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `state` | query | no | `live` \| `ended` | live (running now, or ended in the last minute) or ended (the history). |
| `limit` | query | no | whole number | The most items to return (the engine caps it). |
| `cursor` | query | no | text | Where the previous page ended. |
| `wait` | query | no | number | live only: up to this many seconds (at most 25) for the next change after cursor, the cursor a live page answered with. |
| `agent` | query | no | text | ended only: one agent's sessions. |
| `project` | query | no | text | ended only: one project's. |
| `since` | query | no | number | ended only: ended at or after this time (unix seconds). |
| `until` | query | no | number | ended only: ended before this time (unix seconds). |
| `outcome` | query | no | `refused` \| `too-late` \| `stopped` | ended only: refused (Blackbox stopped an action), too-late, or stopped (either). |
| `kind` | query | no | `session` \| `sub-agent` \| `all` | ended only: session (the default), sub-agent, or all (each session followed by its sub-agents). |

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "agent_name": "",
      "checked": 0,
      "cwd": "",
      "end_reason": "",
      "ended": 0,
      "events": 0,
      "flagged": 0,
      "id": "",
      "kind": "session",
      "last": 0,
      "last_action": "",
      "latest_action": {
        "at": 0,
        "entry_id": "",
        "kind": "",
        "late": false,
        "reason": "",
        "tool": "",
        "verdict": "",
        "what": ""
      },
      "launch": "",
      "model": "",
      "parent": "",
      "pid": 0,
      "profile": "",
      "project": "",
      "prompts": 0,
      "protection": "sandboxed",
      "protection_label": "",
      "refused": 0,
      "root": false,
      "root_note": "",
      "started": 0,
      "status": "live",
      "sub_agents": [
        ""
      ],
      "task": "",
      "too_late": 0,
      "type": "",
      "waiting": "",
      "waiting_for": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.kept_prompt`

`GET /api/v1/agents/instances/{id}/prompts`

A prompt the person chose to keep, as one entry of the instance's timeline (entry: its entry_id), while the person's conversation-text switch allows this caller and prompt-text recording is on (owner only, every read audited first, never cached).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [KeptPrompt](records.md#keptprompt)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `entry` | query | yes | text | The timeline entry's entry_id. |

Example answer:

```json
{
  "at": 0,
  "entry": "",
  "instance": "",
  "text": ""
}
```

## `agents.kept_prompts`

`GET /api/v1/agents/instances/{id}/kept-prompts`

Several kept prompts of one instance in one read (entries: up to 500 timeline entry_ids, comma-separated; each that holds kept text, in the order asked), under the one-entry read's rules and one audit row.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `entries` | query | yes | text | The timeline entries' entry_ids, comma-separated. |

Example answer:

```json
{
  "items": [
    {
      "at": 0,
      "entry": "",
      "instance": "",
      "text": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.list`

`GET /api/v1/agents`

The agents on this machine and whether each is protected.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "custom": false,
      "folder": "",
      "id": "",
      "installed": false,
      "kind": "",
      "name": "",
      "protected": false,
      "reason": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.map`

`GET /api/v1/agents/map`

What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and the newer-than-tested notice.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AgentMap](records.md#agentmap)

Example answer:

```json
{
  "agents": [
    {
      "coverage": [
        {
          "agent_version": "",
          "blackbox": "",
          "date": "",
          "how": "",
          "launch": "",
          "layer": "hooks",
          "os": "",
          "os_version": "",
          "result": "",
          "status": "tested",
          "status_label": "",
          "why": ""
        }
      ],
      "events": [
        {
          "event": "",
          "hooked": false,
          "kind": "",
          "why": ""
        }
      ],
      "home_env": "",
      "id": "",
      "installed": {
        "path": "",
        "version": ""
      },
      "launch_modes": [
        {
          "hooks_run": false,
          "how": "",
          "mode": "",
          "note": ""
        }
      ],
      "name": "",
      "not_covered": [
        ""
      ],
      "processes": "",
      "profiles": {
        "linux": "",
        "macos": "",
        "windows": ""
      },
      "scopes": [
        {
          "hooked": false,
          "note": "",
          "scope": "",
          "where": ""
        }
      ],
      "sources": [
        {
          "read": "",
          "url": ""
        }
      ],
      "sub_agents": "",
      "version_notice": ""
    }
  ],
  "blackbox": "",
  "engine_version": "",
  "layers": [
    {
      "id": "",
      "words": ""
    }
  ],
  "prompt_text": "",
  "schema": 0,
  "statuses": [
    {
      "id": "",
      "words": ""
    }
  ],
  "updated": ""
}
```

## `agents.process`

`GET /api/v1/agents/processes/{id}`

One process by its id: whose agent session it belongs to, its program, its code signer and its sandbox.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AgentProcess](records.md#agentprocess)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "agent": "",
  "agent_pid": 0,
  "app_sandbox": false,
  "exists": false,
  "folder": "",
  "found": false,
  "instance": "",
  "notarised": false,
  "owned": false,
  "path": "",
  "pid": 0,
  "sandboxed": false,
  "signer": "",
  "signer_kind": "",
  "sub_agent": "",
  "team": "",
  "verified": false
}
```

## `agents.profile`

`GET /api/v1/agents/profiles/detail`

What one agent profile runs under, read from the real files: its program and signer, instruction files (redacted), settings, MCP servers, definitions and the risks they make. Only a config home Blackbox knows.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AgentProfileDetail](records.md#agentprofiledetail)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `agent` | query | yes | text | The agent (claude-code, codex,...). |
| `home` | query | yes | text | The config home, as agents.profiles lists it. |
| `project` | query | no | text | A project folder one of its sessions ran in (its project-level files too). |

Example answer:

```json
{
  "agent": "",
  "definitions": [
    ""
  ],
  "home": "",
  "instructions": [
    {
      "modified": 0,
      "path": "",
      "scope": "",
      "size": 0,
      "text": "",
      "truncated": false
    }
  ],
  "mcp_servers": [
    {
      "launch": "",
      "name": "",
      "source": ""
    }
  ],
  "name": "",
  "notarised": false,
  "program": "",
  "project": "",
  "risks": [
    ""
  ],
  "running_flags": [
    ""
  ],
  "sessions_exist": false,
  "sessions_path": "",
  "settings": [
    {
      "allowed": [
        ""
      ],
      "blackbox_hooks": 0,
      "denied": [
        ""
      ],
      "env_names": [
        ""
      ],
      "hooks_off": false,
      "model": "",
      "other_hooks": 0,
      "path": "",
      "permission_mode": "",
      "scope": "",
      "skips_prompts": [
        ""
      ],
      "unloadable": [
        ""
      ]
    }
  ],
  "signature": "",
  "signature_pending": false,
  "signer": "",
  "signer_kind": "",
  "team": "",
  "verified": false,
  "version": ""
}
```

## `agents.profiles`

`GET /api/v1/agents/profiles`

Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "config": "",
      "default": false,
      "home": "",
      "hooked": false,
      "problems": [
        {
          "detail": "",
          "file": "",
          "fixable": false,
          "kind": ""
        }
      ]
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `agents.prompt_text`

`GET /api/v1/agents/prompt-text`

Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold some (never a prompt's text; the switch is in the settings).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [PromptTextState](records.md#prompttextstate)

Example answer:

```json
{
  "days": 0,
  "recording": false,
  "since": 0,
  "statement": "",
  "stored": 0
}
```

## `agents.protect`

`POST /api/v1/agents/{id}/protection`

Protect an agent, or stop protecting it (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AgentProtection](records.md#agentprotection)
- **Answers:** [Agent](records.md#agent)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "custom": false,
  "folder": "",
  "id": "",
  "installed": false,
  "kind": "",
  "name": "",
  "protected": false,
  "reason": ""
}
```

## `agents.protect_all`

`POST /api/v1/agents/protect-all`

Protect every agent, now and later: protect new agents automatically from now on, and every agent found now except one the person switched off. Answers how many it protected and every error.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [AgentProtectAll](records.md#agentprotectall)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "errors": [
    ""
  ],
  "protected": 0
}
```

## `agents.rescan`

`POST /api/v1/agents/rescan`

Look for agents again.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [Job](records.md#job)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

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

## `agents.set_hooks`

`POST /api/v1/agents/coverage/{id}/hooks`

Install a coding agent's hooks (at once), or remove them (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AgentProtection](records.md#agentprotection)
- **Answers:** [AgentHooksChanged](records.md#agenthookschanged)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "agent": "",
  "enabled": false,
  "note": "",
  "target": "",
  "trust_required": false
}
```

## `agents.unprotected`

`GET /api/v1/agents/unprotected`

Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "folder": "",
      "launch": "",
      "name": "",
      "pid": 0,
      "profile": "",
      "reason": "",
      "started": 0
    }
  ],
  "next_cursor": "",
  "total": 0
}
```
