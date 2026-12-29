<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# helper

Back to [the reference](README.md).

## `helper.plan.files`

`GET /api/v1/helper/plans/files`

File Shield's places to watch and the sandboxed agents' rules, signed likewise.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `nonce` | query | yes | text | The helper's fresh nonce (32 lower-case hex): the plan answer is signed for it, and the request's own X-Blackbox-Helper-Nonce must be this same value. |

## `helper.plan.network`

`GET /api/v1/helper/plans/network`

Network Shield's DNS, firewall, cut and SSH plan, signed for the helper's nonce.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `nonce` | query | yes | text | The helper's fresh nonce (32 lower-case hex): the plan answer is signed for it, and the request's own X-Blackbox-Helper-Nonce must be this same value. |

## `helper.plan.system`

`GET /api/v1/helper/plans/system`

The posture and exposure plan, signed likewise.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `nonce` | query | yes | text | The helper's fresh nonce (32 lower-case hex): the plan answer is signed for it, and the request's own X-Blackbox-Helper-Nonce must be this same value. |

## `helper.report.files`

`POST /api/v1/helper/reports/files`

The file events the helper saw (a v2-signed report).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Takes:** object
- **Answers:** object

## `helper.report.incident`

`POST /api/v1/helper/reports/incident`

An incident collection (a v2-signed report).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Takes:** object
- **Answers:** object

## `helper.report.network`

`POST /api/v1/helper/reports/network`

What the enforcer applied and has in effect (a v2-signed report).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Takes:** object
- **Answers:** object

## `helper.report.system`

`POST /api/v1/helper/reports/system`

The posture and exposure findings (a v2-signed report).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Takes:** object
- **Answers:** object
