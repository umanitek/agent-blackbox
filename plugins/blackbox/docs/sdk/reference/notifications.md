<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# notifications

Back to [the reference](README.md).

## `notifications.allow`

`POST /api/v1/notifications/allow`

The person asks to be notified: the system asks them once, from their click (never again when it asked before).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [NotifierState](records.md#notifierstate)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "available": false,
  "can_ask": false,
  "detail": "",
  "kind": "",
  "permission": "",
  "screen_hidden": false,
  "settings": "",
  "settings_label": ""
}
```

## `notifications.delivered`

`POST /api/v1/notifications/delivered`

The feed is shown up to seq: the delivered cursor moves forward only, never past the feed's top. Passing notices nobody has shown waits for the person, unless the program is one they let show them.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [DeliveredMark](records.md#deliveredmark)
- **Answers:** [DeliveredCursor](records.md#deliveredcursor)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "delivered": 0
}
```

## `notifications.feed`

`GET /api/v1/notifications/feed`

The notifications after a cursor, oldest first (after the delivered cursor when since is not given), the feed's top, its delivered cursor and who holds the delivery lease.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NotificationFeed](records.md#notificationfeed)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `since` | query | no | whole number | Only notices after this seq. |
| `limit` | query | no | whole number | The most notices (at most 500; 100). |
| `wait` | query | no | number | Seconds (at most 25) to wait for a notice after since when there is none yet. |

Example answer:

```json
{
  "delivered": 0,
  "holder": "",
  "notices": [
    {
      "agent": "",
      "agent_name": "",
      "at": 0,
      "body": "",
      "category": "",
      "deliver": false,
      "delivery": "",
      "detail": "",
      "held": "",
      "id": "",
      "instance": "",
      "kind": "",
      "level": "",
      "project": "",
      "seq": 0,
      "title": ""
    }
  ],
  "top": 0
}
```

## `notifications.lease`

`POST /api/v1/notifications/lease`

Show the notifications for some seconds (at most 120; renew before it runs out, 0 gives it up): the plugin's own notifier is silent meanwhile, and a later claim takes the lease over. The first claim of a program other than the paired companion app waits for the person; its renewals, and giving the lease up, do not.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [LeaseRequest](records.md#leaserequest)
- **Answers:** [NotificationLease](records.md#notificationlease)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "delivered": 0,
  "holder": "",
  "seconds": 0,
  "until": 0
}
```

## `notifications.notifier`

`GET /api/v1/notifications/notifier`

The plugin's own notifier on this machine: what it is, whether the person allowed it, and the way to the system's notification settings.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NotifierState](records.md#notifierstate)

Example answer:

```json
{
  "available": false,
  "can_ask": false,
  "detail": "",
  "kind": "",
  "permission": "",
  "screen_hidden": false,
  "settings": "",
  "settings_label": ""
}
```

## `notifications.test`

`POST /api/v1/notifications/test`

Hand one harmless notification to the system now and say what became of it (only an installed Blackbox sends one).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [NotificationTest](records.md#notificationtest)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "delivery": {
    "detail": "",
    "outcome": ""
  },
  "notifier": {
    "available": false,
    "can_ask": false,
    "detail": "",
    "kind": "",
    "permission": "",
    "screen_hidden": false,
    "settings": "",
    "settings_label": ""
  },
  "sent": false
}
```
