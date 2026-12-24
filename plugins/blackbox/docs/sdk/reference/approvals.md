<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# approvals

Back to [the reference](README.md).

## `approvals.answer`

`POST /api/v1/approvals/{id}/answer`

A companion app's signed answer to a held change: its paired key's proof, sent by the app the person paired.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [ApprovalAnswer](records.md#approvalanswer)
- **Answers:** [Approval](records.md#approval)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "body_sha256": "",
  "expires_at": 0,
  "id": "",
  "reasons": [
    ""
  ],
  "route": "",
  "state": "waiting",
  "summary": ""
}
```

## `approvals.challenge`

`POST /api/v1/approvals/{id}/challenge`

blackbox approve's first step: a one-time challenge for one held change, proved by root from the person's own terminal.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [ApprovalChallenge](records.md#approvalchallenge)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "folder": "",
  "nonce": ""
}
```

## `approvals.confirm`

`POST /api/v1/approvals/{id}/confirm`

Its second step: the held change is approved only when root wrote the challenge.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [Approval](records.md#approval)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "body_sha256": "",
  "expires_at": 0,
  "id": "",
  "reasons": [
    ""
  ],
  "route": "",
  "state": "waiting",
  "summary": ""
}
```

## `approvals.get`

`GET /api/v1/approvals/{id}`

One held change.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Approval](records.md#approval)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "body_sha256": "",
  "expires_at": 0,
  "id": "",
  "reasons": [
    ""
  ],
  "route": "",
  "state": "waiting",
  "summary": ""
}
```

## `approvals.pair`

`POST /api/v1/pairing`

A companion app pairs its key: proved with the key in force it pairs at once; a first or fresh key is held for the person. Sent by the app the person paired, checked as an answer is.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [PairingRequest](records.md#pairingrequest)
- **Answers:** [Pairing](records.md#pairing)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "confirm_here": false,
  "confirm_in_terminal": false,
  "paired": false
}
```

## `approvals.pairing`

`GET /api/v1/pairing`

Whether a companion app's key is paired, and where the person can confirm a held change.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Pairing](records.md#pairing)

Example answer:

```json
{
  "confirm_here": false,
  "confirm_in_terminal": false,
  "paired": false
}
```

## `approvals.waiting`

`GET /api/v1/approvals`

Changes waiting for the person's confirmation.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "body_sha256": "",
      "expires_at": 0,
      "id": "",
      "reasons": [
        ""
      ],
      "route": "",
      "state": "waiting",
      "summary": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```
