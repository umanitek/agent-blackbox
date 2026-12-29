<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# permissions

Back to [the reference](README.md).

## `permissions.answer`

`POST /api/v1/asks/{id}/answer`

Answer an agent's ask: once, always or deny (allowing may wait for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AskAnswer](records.md#askanswer)
- **Answers:** [Ask](records.md#ask)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "agent": "",
  "agent_name": "",
  "answers": [
    {
      "choice": "once",
      "label": ""
    }
  ],
  "asked_at": 0,
  "capability": "",
  "cost": "",
  "default": "",
  "detail": "",
  "id": "",
  "name": "",
  "project": "",
  "project_choice": "",
  "state": "waiting",
  "text": "",
  "what": ""
}
```

## `permissions.catalogue`

`GET /api/v1/permissions/catalogue`

The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a restart and the lists no setting relaxes — for every agent, or one agent and/or one project.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `agent` | query | no | text | Only this agent's view. |
| `project` | query | no | text | Only this project folder's view. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```

## `permissions.clear`

`POST /api/v1/permissions/clear`

Remove one rule (removing a block or an ask waits for the person); answers the card.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [PermissionClear](records.md#permissionclear)
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```

## `permissions.folders_clear`

`POST /api/v1/permissions/folders/clear`

Remove one folder rule (that waits for the person); answers the card.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [FolderClear](records.md#folderclear)
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```

## `permissions.folders_set`

`POST /api/v1/permissions/folders`

Keep a folder from agents (no access, or read only) for an agent and/or a project: a new rule or a narrowing applies at once, a widening waits for the person; answers the card.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [FolderSet](records.md#folderset)
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```

## `permissions.held_back`

`GET /api/v1/asks/held-back`

The permissions Blackbox stopped asking an agent about after several denials (it refuses them meanwhile).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "asked": 0,
      "capability": "",
      "instance": "",
      "text": "",
      "until": 0
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `permissions.list`

`GET /api/v1/permissions`

Each capability's setting for an agent (an agent may read its own).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `agent` | query | no | text | Only this agent's settings. |

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "capability": "",
      "mode": "allow",
      "project": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `permissions.open_place_accept`

`POST /api/v1/permissions/open-places`

Accept a place this machine could not close to agents as open; that waits for the person.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [OpenPlaceChange](records.md#openplacechange)
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```

## `permissions.open_place_clear`

`POST /api/v1/permissions/open-places/clear`

Stop accepting a place as open; answers the card.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [OpenPlaceChange](records.md#openplacechange)
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```

## `permissions.request`

`POST /api/v1/asks`

An agent asks for a permission it does not have; the person answers.

- **Who may call it:** code an agent runs (agent)
- **Changes Blackbox:** yes
- **Takes:** [AskRequest](records.md#askrequest)
- **Answers:** [Ask](records.md#ask)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "agent": "",
  "agent_name": "",
  "answers": [
    {
      "choice": "once",
      "label": ""
    }
  ],
  "asked_at": 0,
  "capability": "",
  "cost": "",
  "default": "",
  "detail": "",
  "id": "",
  "name": "",
  "project": "",
  "project_choice": "",
  "state": "waiting",
  "text": "",
  "what": ""
}
```

## `permissions.requests`

`GET /api/v1/asks`

Permissions agents asked for (an agent sees only its own).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "agent_name": "",
      "answers": [
        {
          "choice": "once",
          "label": ""
        }
      ],
      "asked_at": 0,
      "capability": "",
      "cost": "",
      "default": "",
      "detail": "",
      "id": "",
      "name": "",
      "project": "",
      "project_choice": "",
      "state": "waiting",
      "text": "",
      "what": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `permissions.set`

`POST /api/v1/permissions`

Set a capability for some agents: tightening applies, loosening waits for the person.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [PermissionChange](records.md#permissionchange)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "capability": "",
      "mode": "allow",
      "project": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `permissions.stop_for_restart`

`POST /api/v1/permissions/restart-needed/stop`

Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms it).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AgentStop](records.md#agentstop)
- **Answers:** [PermissionCatalogue](records.md#permissioncatalogue)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "always_blocked": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "always_on": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "folders": [
    {
      "access": "none",
      "agent": "",
      "path": "",
      "path_shown": "",
      "project": "",
      "project_shown": ""
    }
  ],
  "hooks_only_note": "",
  "loosening_note": "",
  "never": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "not_closed": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "not_controllable": [
    {
      "name": "",
      "permission": "",
      "why": ""
    }
  ],
  "open_places": [
    {
      "path": "",
      "path_shown": "",
      "refused": false
    }
  ],
  "permissions": [
    {
      "applies": "now",
      "applies_line": "",
      "controllable": false,
      "cost": "",
      "default": "block",
      "id": "",
      "mode": "block",
      "modes": [
        ""
      ],
      "name": "",
      "note": "",
      "ports": false,
      "set_here": false,
      "unlocks": "",
      "when_blocked": ""
    }
  ],
  "restart_needed": [
    {
      "agent": "",
      "instance": "",
      "name": "",
      "note": "",
      "pid": 0
    }
  ],
  "rules": [
    {
      "agent": "",
      "mode": "block",
      "permission": "",
      "ports": [
        0
      ],
      "project": "",
      "project_shown": "",
      "target": ""
    }
  ],
  "sandbox_unavailable": "",
  "scope_agent": "",
  "scope_agents": [
    {
      "id": "",
      "name": "",
      "sandboxed": false
    }
  ],
  "scope_project": "",
  "scope_words": "",
  "unread": [
    {
      "id": "",
      "list": "permissions",
      "text": "",
      "why": ""
    }
  ]
}
```
