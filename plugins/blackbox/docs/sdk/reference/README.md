<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# HTTP API reference

The local Blackbox engine, on 127.0.0.1 only. Use it through the client libraries (blackbox); this document is their contract.

API version 1.0.0 (`/api/v1`). The Python and TypeScript clients call these operations for you; this reference says exactly what each one takes and answers.

Each operation says who may call it: the person's own programs (**owner**), code an agent runs (**agent**), or any local program (**unidentified**); a few reads are also open to the dashboard's read-only view (**viewer**), which never changes anything. Blackbox decides which one a caller is, on every request. A change that lowers protection may be **held**: the engine answers 428 with the held change, and it applies once the person says yes.

| Group | Operations |
|---|---|
| [activity](activity.md) | 1 |
| [agents](agents.md) | 21 |
| [approvals](approvals.md) | 7 |
| [check](check.md) | 1 |
| [events](events.md) | 1 |
| [findings](findings.md) | 5 |
| [health](health.md) | 1 |
| [helper](helper.md) | 7 |
| [hooks](hooks.md) | 1 |
| [jobs](jobs.md) | 1 |
| [notifications](notifications.md) | 6 |
| [overview](overview.md) | 1 |
| [permissions](permissions.md) | 13 |
| [protection](protection.md) | 2 |
| [settings](settings.md) | 4 |
| [shields](shields.md) | 41 |
| [threats](threats.md) | 7 |

All 199 records are on [one page](records.md).
