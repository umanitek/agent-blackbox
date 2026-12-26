<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# shields

Back to [the reference](README.md).

## `shields.addition`

`GET /api/v1/shields/{id}/addition`

Read an add-on's addition (it only reads); other query names are its own.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldAddition](records.md#shieldaddition)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `name` | query | yes | text | Which. |

Example answer:

```json
{
  "data": {},
  "name": "",
  "provider": "",
  "shield": ""
}
```

## `shields.additions`

`GET /api/v1/shields/{id}/additions`

What add-ons serve on this shield, each with its query names and data schema.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "items": [
    {
      "judged": false,
      "method": "",
      "name": "",
      "params": [
        ""
      ],
      "provider": "",
      "schema": {}
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.change_addition`

`POST /api/v1/shields/{id}/addition`

Change through an add-on's addition (held when it weakens).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AdditionChange](records.md#additionchange)
- **Answers:** [ShieldAddition](records.md#shieldaddition)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "data": {},
  "name": "",
  "provider": "",
  "shield": ""
}
```

## `shields.event`

`GET /api/v1/shields/{id}/event`

One event of a shield's report by its event_id, WHOLE: the person's request (asked) and its story (which never quotes the request), while the person's conversation-text switch allows this caller (owner only, every read audited first, never cached); while sandbox mode is on, a Playground test's too, marked sandbox.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldEvent](records.md#shieldevent)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `event` | query | yes | text | The event's event_id. |

Example answer:

```json
{
  "asked": "",
  "at": 0,
  "command": "",
  "event_id": "",
  "facts": [
    {
      "label": "",
      "mono": false,
      "value": ""
    }
  ],
  "identifier": "",
  "logo": "",
  "outcome": "",
  "sandbox": false,
  "session": {
    "agent": "",
    "end": "",
    "id": "",
    "model": "",
    "start": "",
    "status": "",
    "steps": 0
  },
  "severity": "",
  "story": "",
  "timeline": [
    {
      "at": 0,
      "label": "",
      "result": "",
      "this": false,
      "threat_titles": [
        ""
      ],
      "threats": [
        ""
      ],
      "tool": "",
      "type": ""
    }
  ],
  "title": "",
  "tool": "",
  "what_to_do": [
    ""
  ]
}
```

## `shields.events`

`GET /api/v1/shields/{id}/events`

A shield's local events report, newest first: what happened, what to do, the facts and the session's steps (never the person's request in a list); while sandbox mode is on, the Playground's tests too, merged by time, each marked sandbox (the owner only).

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "items": [
    {
      "asked": "",
      "at": 0,
      "command": "",
      "event_id": "",
      "facts": [
        {
          "label": "",
          "mono": false,
          "value": ""
        }
      ],
      "identifier": "",
      "logo": "",
      "outcome": "",
      "sandbox": false,
      "session": {
        "agent": "",
        "end": "",
        "id": "",
        "model": "",
        "start": "",
        "status": "",
        "steps": 0
      },
      "severity": "",
      "story": "",
      "timeline": [
        {
          "at": 0,
          "label": "",
          "result": "",
          "this": false,
          "threat_titles": [
            ""
          ],
          "threats": [
            ""
          ],
          "tool": "",
          "type": ""
        }
      ],
      "title": "",
      "tool": "",
      "what_to_do": [
        ""
      ]
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.changes`

`GET /api/v1/shields/file-shield/changes`

Real-time changes inside protected items and watched folders after a cursor, in order; next_cursor is where to read on.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `cursor` | query | no | text | Where the previous page ended. |

Example answer:

```json
{
  "items": [
    {
      "at": 0,
      "cursor": "",
      "item": "",
      "kind": "created",
      "path": "",
      "program": "",
      "scope": "protected"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.open`

`POST /api/v1/shields/file-shield/sandbox/open`

Relaunch a GUI editor (cursor or windsurf) inside the sandbox.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [OpenInSandbox](records.md#openinsandbox)
- **Answers:** [SandboxOpened](records.md#sandboxopened)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "message": ""
}
```

## `shields.files.protect`

`POST /api/v1/shields/file-shield/protected`

Protect one more file or folder (at once); answers the protected list.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [ProtectRequest](records.md#protectrequest)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "built_in": false,
      "enforced": false,
      "enforcement": "",
      "exists": false,
      "hits": 0,
      "item": "",
      "kind": "file"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.protected`

`GET /api/v1/shields/file-shield/protected`

The files and folders protected from agents: the person's own, then the built-in ones.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "built_in": false,
      "enforced": false,
      "enforcement": "",
      "exists": false,
      "hits": 0,
      "item": "",
      "kind": "file"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.refusals`

`GET /api/v1/shields/file-shield/refusals`

The newest times an agent was refused a protected item, newest first.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | whole number | How many (at most 200; 50 when not given). |

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "at": 0,
      "decision": "",
      "instance": "",
      "item": "",
      "kind": "",
      "path": "",
      "route": "",
      "sub_agent": "",
      "tool": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.sandbox`

`GET /api/v1/shields/file-shield/sandbox`

The OS sandbox agents run in: its layers, agents, launchers and editors.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SandboxStatus](records.md#sandboxstatus)

Example answer:

```json
{
  "agents": [
    {
      "commands": [
        ""
      ],
      "id": "",
      "launcher": false,
      "name": "",
      "protection": "sandboxed",
      "protection_label": "",
      "protection_note": "",
      "sandboxed": false
    }
  ],
  "apps": [
    {
      "id": "",
      "installed": false,
      "name": "",
      "note": ""
    }
  ],
  "coverage": [
    {
      "covered": false,
      "how": "",
      "launch": ""
    }
  ],
  "layers": [
    {
      "enforced": "yes",
      "layer": "",
      "note": ""
    }
  ],
  "on_path": false,
  "profile": "",
  "restart_note": "",
  "unavailable": ""
}
```

## `shields.files.unprotect`

`POST /api/v1/shields/file-shield/protected/remove`

Stop protecting a file or folder (that waits for the person); answers the protected list.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ProtectRequest](records.md#protectrequest)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "built_in": false,
      "enforced": false,
      "enforcement": "",
      "exists": false,
      "hits": 0,
      "item": "",
      "kind": "file"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.get`

`GET /api/v1/shields/{id}`

One shield.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldStatus](records.md#shieldstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "beta": false,
  "blocking": false,
  "claims": [
    ""
  ],
  "enabled": false,
  "id": "",
  "name": "",
  "options": [
    {
      "name": "",
      "values": [
        ""
      ]
    }
  ],
  "page": "",
  "problems": [
    ""
  ],
  "sections": [
    {
      "help": "",
      "rows": [
        {
          "icon": "",
          "logo": "",
          "state": "",
          "sub": "",
          "text": ""
        }
      ],
      "title": ""
    }
  ],
  "tagline": ""
}
```

## `shields.list`

`GET /api/v1/shields`

Every shield and whether it is on.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "beta": false,
      "blocking": false,
      "claims": [
        ""
      ],
      "enabled": false,
      "id": "",
      "name": "",
      "options": [
        {
          "name": "",
          "values": [
            ""
          ]
        }
      ],
      "page": "",
      "problems": [
        ""
      ],
      "sections": [
        {
          "help": "",
          "rows": [
            {
              "icon": "",
              "logo": "",
              "state": "",
              "sub": "",
              "text": ""
            }
          ],
          "title": ""
        }
      ],
      "tagline": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.accept_list_size`

`POST /api/v1/shields/network-shield/lists/accept-size`

Accept a public list's new size (that waits for the person); answers every list.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ListSizeAcceptance](records.md#listsizeacceptance)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "copy_date": "",
      "id": "",
      "name": "",
      "names": 0,
      "problem": "",
      "refused": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.address`

`GET /api/v1/shields/network-shield/address`

What this machine knows of an address: the name DNS Shield saw it looked up as, and when (never an outside lookup).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [AddressInfo](records.md#addressinfo)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `ip` | query | yes | text | The IP address (v4 or v6). |

Example answer:

```json
{
  "country": "",
  "domain": "",
  "ip": "",
  "network": "",
  "seen_at": 0,
  "source": ""
}
```

## `shields.network.approve_key`

`POST /api/v1/shields/network-shield/ssh/keys/approve`

Let a key that can log in here log in over SSH (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [SshKeyApproval](records.md#sshkeyapproval)
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "approved": [
    {
      "fingerprint": "",
      "kind": "key",
      "label": "",
      "origin": "local",
      "users": [
        ""
      ]
    }
  ],
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "agents_paused": false,
    "auto_release_at": 0,
    "detail": "",
    "frozen": false,
    "in_effect": false,
    "level": "",
    "network": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "file": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_read_at": 0,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "fingerprint": "",
      "local_port": 0,
      "method": "",
      "pid": 0,
      "program": "",
      "remote_ip": "",
      "remote_port": 0,
      "started": 0,
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "local_entries_allowed": false,
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.block_address`

`POST /api/v1/shields/network-shield/remote/block`

Refuse an address inbound for some minutes (at once: it only protects more); answers the remote lock.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [AddressBlock](records.md#addressblock)
- **Answers:** [RemoteLock](records.md#remotelock)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "lock": false
}
```

## `shields.network.blocks`

`GET /api/v1/shields/network-shield/blocks`

The latest names the helper refused, newest first, a page at a time (the latest 300 are kept).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | whole number | How many on this page (1 to 300; 100 when not given). |
| `cursor` | query | no | text | Where the previous page ended. |

Example answer:

```json
{
  "items": [
    {
      "at": 0,
      "count": 0,
      "domain": "",
      "list": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.end_session`

`POST /api/v1/shields/network-shield/remote/sessions/end`

End a live remote session (the system protection helper ends it; at once: it only protects more). Refused on Linux, where the helper ends none yet: block its address instead.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [SessionEnd](records.md#sessionend)
- **Answers:** [SessionEndRequested](records.md#sessionendrequested)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "requested": false,
  "session_id": ""
}
```

## `shields.network.exposure`

`GET /api/v1/shields/network-shield/exposure`

What is exposed on this machine: what listens for connections, what starts by itself, and the tamper look.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ExposureView](records.md#exposureview)

Example answer:

```json
{
  "listeners": [
    {
      "address": "",
      "claims_own": false,
      "first_seen": 0,
      "own": false,
      "pid": 0,
      "port": 0,
      "program": "",
      "protocol": "",
      "risk": "critical",
      "service": "",
      "signature": {
        "app_name": "",
        "bundle_id": "",
        "kind": "",
        "notarised": false,
        "signer": "",
        "team": "",
        "version": ""
      },
      "why": ""
    }
  ],
  "startup": [
    {
      "added_at": 0,
      "claims_own": false,
      "id": "",
      "kind": "",
      "kind_name": "",
      "label": "",
      "own": false,
      "program": "",
      "risk": "critical",
      "signature": {
        "app_name": "",
        "bundle_id": "",
        "kind": "",
        "notarised": false,
        "signer": "",
        "team": "",
        "version": ""
      },
      "why": ""
    }
  ],
  "tamper": {
    "checked": false,
    "dns_ok": false,
    "dns_servers": [
      ""
    ],
    "dns_shield": false,
    "firewall": "",
    "guard": false,
    "proxy": [
      ""
    ],
    "vpn_count": 0
  },
  "updated_at": 0,
  "watching": false
}
```

## `shields.network.freeze`

`GET /api/v1/shields/network-shield/freeze`

Whether this machine is frozen.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [FreezeStatus](records.md#freezestatus)

Example answer:

```json
{
  "agents_paused": false,
  "auto_release_at": 0,
  "detail": "",
  "frozen": false,
  "in_effect": false,
  "level": "",
  "network": "",
  "organisation": "",
  "reason": "",
  "since": 0
}
```

## `shields.network.freeze_machine`

`POST /api/v1/shields/network-shield/freeze`

Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [Freeze](records.md#freeze)
- **Answers:** [FreezeStatus](records.md#freezestatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "agents_paused": false,
  "auto_release_at": 0,
  "detail": "",
  "frozen": false,
  "in_effect": false,
  "level": "",
  "network": "",
  "organisation": "",
  "reason": "",
  "since": 0
}
```

## `shields.network.lists`

`GET /api/v1/shields/network-shield/lists`

The public blocklists Network Shield reads, and whether a new size waits for the person.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "copy_date": "",
      "id": "",
      "name": "",
      "names": 0,
      "problem": "",
      "refused": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.overview`

`GET /api/v1/shields/network-shield/overview`

The page's top: the protections in force, the system protection helper's report, the threat graph's state, the busiest refused names and the shield's alerts.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NetworkOverview](records.md#networkoverview)

Example answer:

```json
{
  "addons": false,
  "alerts": [
    {
      "at": 0,
      "kind": "",
      "severity": "info",
      "text": "",
      "title": ""
    }
  ],
  "blocking": false,
  "enforcer": {
    "blocked_total": 0,
    "cut_active": false,
    "cut_total": 0,
    "dns_active": false,
    "errors": {},
    "firewall_active": false,
    "firewall_dropped": 0,
    "installed": false,
    "pf_enabled": false,
    "queries": 0,
    "remote_lock_active": false,
    "reported_at": 0,
    "resolver_ok": false,
    "running": false,
    "ssh_lockdown_active": false
  },
  "graph": {
    "complete": false,
    "domains": 0,
    "ips": 0,
    "keeping_last_lists": false,
    "loading": false,
    "reachable": false,
    "ready": false,
    "syncing": false
  },
  "helper": false,
  "protections": [
    ""
  ],
  "top_blocked": [
    {
      "at": 0,
      "count": 0,
      "domain": "",
      "list": ""
    }
  ]
}
```

## `shields.network.posture`

`GET /api/v1/shields/network-shield/posture`

How well this machine is set up: the score, each check and the fixes wanted and applied.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [PostureView](records.md#postureview)

Example answer:

```json
{
  "applied": [
    ""
  ],
  "checked": false,
  "checks": [
    {
      "detail": "",
      "fix": "",
      "id": "",
      "settings": "",
      "status": "ok",
      "title": "",
      "weight": 0,
      "why": ""
    }
  ],
  "score": 0,
  "updated_at": 0,
  "wanted": [
    ""
  ],
  "watching": false
}
```

## `shields.network.posture_fix`

`POST /api/v1/shields/network-shield/posture/fix`

Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [PostureFix](records.md#posturefix)
- **Answers:** [PostureFixes](records.md#posturefixes)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "wanted": [
    ""
  ]
}
```

## `shields.network.posture_refresh`

`POST /api/v1/shields/network-shield/posture/refresh`

Ask the system protection helper for a fresh posture look (at once).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [PostureRefreshRequested](records.md#posturerefreshrequested)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "refresh": 0
}
```

## `shields.network.remote`

`GET /api/v1/shields/network-shield/remote`

Remote access to this machine: its lock, the automatic block, blocked addresses and failed logins.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [RemoteAccess](records.md#remoteaccess)

Example answer:

```json
{
  "apps": [
    {
      "active": false,
      "id": "",
      "kind": "app",
      "name": "",
      "pids": [
        0
      ],
      "ports": [
        0
      ]
    }
  ],
  "auto_block": {
    "because": "",
    "in_force": false
  },
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "endable_kinds": [
    ""
  ],
  "failed_logins": [
    {
      "count": 0,
      "ip": "",
      "last": 0,
      "users": [
        ""
      ]
    }
  ],
  "failed_timeline": [
    0
  ],
  "listed_kinds": [
    ""
  ],
  "lock": false,
  "lock_active": false,
  "lock_error": "",
  "recent": [
    {
      "at": 0,
      "kind": "",
      "remote_ip": "",
      "severity": "info",
      "text": ""
    }
  ],
  "services": [
    {
      "id": "",
      "label": "",
      "on": false
    }
  ],
  "sessions": [
    {
      "duration": 0,
      "fingerprint": "",
      "how": "",
      "how_label": "",
      "id": "",
      "local_port": 0,
      "method": "",
      "pid": 0,
      "processes": [
        {
          "name": "",
          "path": "",
          "pid": 0
        }
      ],
      "remote_ip": "",
      "remote_port": 0,
      "started": 0,
      "user": "",
      "who": {
        "host": "",
        "ip": "",
        "tailscale_name": ""
      }
    }
  ],
  "tunnels": [
    {
      "active": false,
      "id": "",
      "kind": "app",
      "name": "",
      "pids": [
        0
      ],
      "ports": [
        0
      ]
    }
  ],
  "watching": false
}
```

## `shields.network.remote_settings`

`POST /api/v1/shields/network-shield/remote/settings`

Lock or unlock remote access, or switch the automatic block (unlocking and switching it off wait for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [RemoteSettingsChange](records.md#remotesettingschange)
- **Answers:** [RemoteLock](records.md#remotelock)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "lock": false
}
```

## `shields.network.remove_key`

`POST /api/v1/shields/network-shield/ssh/keys/remove`

Remove a key from one user's authorized-keys file (the system protection helper does it).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [SshKeyRemoval](records.md#sshkeyremoval)
- **Answers:** [SshKeyRemovalRequested](records.md#sshkeyremovalrequested)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "requested": false
}
```

## `shields.network.ssh`

`GET /api/v1/shields/network-shield/ssh`

SSH access as Network Shield sees it.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

Example answer:

```json
{
  "approved": [
    {
      "fingerprint": "",
      "kind": "key",
      "label": "",
      "origin": "local",
      "users": [
        ""
      ]
    }
  ],
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "agents_paused": false,
    "auto_release_at": 0,
    "detail": "",
    "frozen": false,
    "in_effect": false,
    "level": "",
    "network": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "file": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_read_at": 0,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "fingerprint": "",
      "local_port": 0,
      "method": "",
      "pid": 0,
      "program": "",
      "remote_ip": "",
      "remote_port": 0,
      "started": 0,
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "local_entries_allowed": false,
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.ssh_settings`

`POST /api/v1/shields/network-shield/ssh/settings`

Set SSH access's level (lowering it waits for the person) or remove stored approvals not in force.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [SshSettingsChange](records.md#sshsettingschange)
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "approved": [
    {
      "fingerprint": "",
      "kind": "key",
      "label": "",
      "origin": "local",
      "users": [
        ""
      ]
    }
  ],
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "agents_paused": false,
    "auto_release_at": 0,
    "detail": "",
    "frozen": false,
    "in_effect": false,
    "level": "",
    "network": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "file": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_read_at": 0,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "fingerprint": "",
      "local_port": 0,
      "method": "",
      "pid": 0,
      "program": "",
      "remote_ip": "",
      "remote_port": 0,
      "started": 0,
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "local_entries_allowed": false,
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.system`

`GET /api/v1/shields/network-shield/system`

The machine now: CPU, memory, disks and uptime.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SystemStatus](records.md#systemstatus)

Example answer:

```json
{
  "battery": {
    "percent": 0,
    "plugged": false,
    "seconds_left": 0
  },
  "cpu_cores": [
    0
  ],
  "cpu_load": [
    0
  ],
  "cpu_logical": 0,
  "cpu_percent": 0,
  "cpu_physical": 0,
  "disk_read_rate": 0,
  "disk_write_rate": 0,
  "disks": [
    {
      "free": 0,
      "mount": "",
      "percent": 0,
      "total": 0,
      "used": 0
    }
  ],
  "interfaces": [
    {
      "bytes_in": 0,
      "bytes_out": 0,
      "drops": 0,
      "errors": 0,
      "loopback": false,
      "name": "",
      "packets_in": 0,
      "packets_out": 0,
      "rate_in": 0,
      "rate_out": 0,
      "speed_mbps": 0,
      "up": false
    }
  ],
  "memory": {
    "active": 0,
    "available": 0,
    "free": 0,
    "inactive": 0,
    "swap_percent": 0,
    "swap_total": 0,
    "swap_used": 0,
    "total": 0,
    "used": 0,
    "wired": 0
  },
  "memory_percent": 0,
  "processes": 0,
  "taken_at": 0,
  "uptime_seconds": 0
}
```

## `shields.network.tamper_guard`

`POST /api/v1/shields/network-shield/tamper-guard`

Switch the tamper guard on (at once) or off (while it is on, that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [TamperGuardChange](records.md#tamperguardchange)
- **Answers:** [TamperGuardState](records.md#tamperguardstate)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "on": false
}
```

## `shields.network.traffic`

`GET /api/v1/shields/network-shield/traffic`

Which programs talk to the internet now, and how fast.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NetworkTraffic](records.md#networktraffic)

Example answer:

```json
{
  "apps": [
    {
      "agent": "",
      "blackbox": false,
      "bytes_in": 0,
      "bytes_out": 0,
      "connections": [
        {
          "bytes_in": 0,
          "bytes_out": 0,
          "cut": false,
          "direction": "out",
          "dropped": false,
          "local": false,
          "protocol": "",
          "rate_in": 0,
          "rate_out": 0,
          "remote_ip": "",
          "remote_port": 0,
          "threat": ""
        }
      ],
      "local_rate_in": 0,
      "local_rate_out": 0,
      "name": "",
      "pid": 0,
      "rate_in": 0,
      "rate_out": 0
    }
  ],
  "available": false,
  "local_rate_in": 0,
  "local_rate_out": 0,
  "rate_in": 0,
  "rate_out": 0,
  "reason": "",
  "taken_at": 0,
  "threats": 0
}
```

## `shields.network.unapprove_key`

`POST /api/v1/shields/network-shield/ssh/keys/unapprove`

Take back the person's own approval of a key (at once).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [SshKeyChoice](records.md#sshkeychoice)
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "approved": [
    {
      "fingerprint": "",
      "kind": "key",
      "label": "",
      "origin": "local",
      "users": [
        ""
      ]
    }
  ],
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "agents_paused": false,
    "auto_release_at": 0,
    "detail": "",
    "frozen": false,
    "in_effect": false,
    "level": "",
    "network": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "file": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_read_at": 0,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "fingerprint": "",
      "local_port": 0,
      "method": "",
      "pid": 0,
      "program": "",
      "remote_ip": "",
      "remote_port": 0,
      "started": 0,
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "local_entries_allowed": false,
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.unblock`

`POST /api/v1/shields/network-shield/remote/unblock`

Unblock an address the automatic block blocked (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AddressUnblock](records.md#addressunblock)
- **Answers:** [RemoteLock](records.md#remotelock)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "lock": false
}
```

## `shields.network.unfreeze`

`POST /api/v1/shields/network-shield/freeze/lift`

Lift this machine's freeze: the person's own yes (that waits for them) or the organisation's release code.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [Unfreeze](records.md#unfreeze)
- **Answers:** [FreezeStatus](records.md#freezestatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "agents_paused": false,
  "auto_release_at": 0,
  "detail": "",
  "frozen": false,
  "in_effect": false,
  "level": "",
  "network": "",
  "organisation": "",
  "reason": "",
  "since": 0
}
```

## `shields.settings`

`GET /api/v1/shields/{id}/settings`

One shield's settings form, as Settings draws it, and its saved values.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldSettingsForm](records.md#shieldsettingsform)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "enabled": false,
  "fields": [
    {
      "guards_key_places": false,
      "help": "",
      "key": "",
      "kind": "toggle",
      "label": "",
      "options": [
        {
          "id": "",
          "logo": "",
          "name": "",
          "note": "",
          "status": ""
        }
      ],
      "pattern": ""
    }
  ],
  "id": "",
  "problems": [
    ""
  ],
  "unreadable": [
    {
      "option": "",
      "shown": "",
      "text": "",
      "why": ""
    }
  ],
  "values": [
    {
      "key": "",
      "values": [
        ""
      ]
    }
  ]
}
```

## `shields.update_settings`

`POST /api/v1/shields/{id}/settings`

Switch a shield on or off and change its settings (turning protection down waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ShieldSettingsChange](records.md#shieldsettingschange)
- **Answers:** [ShieldSettingsForm](records.md#shieldsettingsform)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "enabled": false,
  "fields": [
    {
      "guards_key_places": false,
      "help": "",
      "key": "",
      "kind": "toggle",
      "label": "",
      "options": [
        {
          "id": "",
          "logo": "",
          "name": "",
          "note": "",
          "status": ""
        }
      ],
      "pattern": ""
    }
  ],
  "id": "",
  "problems": [
    ""
  ],
  "unreadable": [
    {
      "option": "",
      "shown": "",
      "text": "",
      "why": ""
    }
  ],
  "values": [
    {
      "key": "",
      "values": [
        ""
      ]
    }
  ]
}
```
