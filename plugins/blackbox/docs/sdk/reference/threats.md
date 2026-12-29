<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# threats

Back to [the reference](README.md).

## `threats.accept_listing`

`POST /api/v1/threats/accept-listing`

Accept that verified records the DKG node listed before are gone (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Answers:** [ListingAccepted](records.md#listingaccepted)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "accepted": 0,
  "still_listed": 0
}
```

## `threats.browse`

`GET /api/v1/threats/browse`

One page of a threat-graph tier: its threats after the filters, the totals of the whole filtered result, and whether the public tier's live part answered. The owner's only: a rule list would let an agent map the rules to probe them.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [GraphPage](records.md#graphpage)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `tier` | query | no | text | public or community (public when not given). |
| `limit` | query | no | whole number | How many rows (1 to 500; 100 when not given). |
| `offset` | query | no | text | Where the page starts in the filtered result (0 when not given). |
| `category` | query | no | text | Only this kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc). |
| `ecosystem` | query | no | text | Only packages of this ecosystem (npm, pypi, …). |
| `search` | query | no | text | Only rows whose identifier, name, category or severity holds this text. |

Example answer:

```json
{
  "category_totals": [
    {
      "count": 0,
      "name": ""
    }
  ],
  "ecosystem_totals": [
    {
      "count": 0,
      "name": ""
    }
  ],
  "limit": 0,
  "live_unavailable": "",
  "offset": 0,
  "partial": false,
  "rows": [
    {
      "category": "",
      "enforcement": "",
      "identifier": "",
      "name": "",
      "reporter_count": 0,
      "severity": "",
      "stage": "",
      "stage_reason": ""
    }
  ],
  "tier": "public",
  "total": 0,
  "total_capped": false
}
```

## `threats.community`

`GET /api/v1/threats/community`

The community tier as this node holds it: its threats, those 2 or more reporters corroborate, the new ones of the last day, how many machines contribute, this node's standing with the graph and whether it shares. The owner's only.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [CommunityStats](records.md#communitystats)

Example answer:

```json
{
  "admission_text": "",
  "community_threats": 0,
  "contributing_agents": 0,
  "corroborated_2plus": 0,
  "join_text": "",
  "new_today": 0,
  "sharing_enabled": false
}
```

## `threats.lookup`

`GET /api/v1/threats/lookup`

What the threat graph says about one exact value.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatMatch](records.md#threatmatch)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `value` | query | yes | text | A domain, an address or a package, exactly. |

Example answer:

```json
{
  "category": "",
  "checked": [
    ""
  ],
  "found": false,
  "hint": "",
  "matches": [
    ""
  ],
  "severity": "",
  "tier": "",
  "title": "",
  "value": ""
}
```

## `threats.rule`

`GET /api/v1/threats/rules/{id}`

What the verified threat graph says about one rule, by its identifier (a finding's rule id). The owner's only: a rule id would let an agent map the rules to probe them.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatRule](records.md#threatrule)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "advisory_id": "",
  "arg_shape": "",
  "category": "",
  "community": {
    "enforcement": "",
    "first_seen": 0,
    "last_seen": 0,
    "reporters": 0,
    "stage": "",
    "stage_reason": ""
  },
  "contributor": "",
  "danger_shape": "",
  "description": "",
  "ecosystem": "",
  "file_category": "",
  "fixed_version": "",
  "identifier": "",
  "ioc_type": "",
  "kind": "",
  "modified": "",
  "name": "",
  "owasp": "",
  "package": "",
  "references": [
    ""
  ],
  "severity": "",
  "skill": "",
  "skill_version": "",
  "source_id": "",
  "sources": [
    ""
  ],
  "tier": "verified",
  "tool": "",
  "version": ""
}
```

## `threats.status`

`GET /api/v1/threats`

How current the local threat graph is.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatStatus](records.md#threatstatus)

Example answer:

```json
{
  "community_rules": 0,
  "community_version": "",
  "compiled_assets": 0,
  "downloaded_assets": 0,
  "downloaded_triples": 0,
  "graph_assets": 0,
  "last_sync": 0,
  "lookups": {
    "label": "",
    "state": "live",
    "text": ""
  },
  "percent_downloaded": 0,
  "phase_text": "",
  "state": "synced",
  "sync_progress": {
    "community": {
      "count": 0,
      "label": "",
      "state": ""
    },
    "public": {
      "count": 0,
      "label": "",
      "state": ""
    }
  },
  "verified_rules": 0
}
```

## `threats.sync`

`POST /api/v1/threats/sync`

Bring the local threat graph up to date.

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
