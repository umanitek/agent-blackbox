# Read findings

A finding is something Blackbox noticed in an action: a risky command, a package from a bad
source, a protected file an agent reached for. `bb.findings` reads them, newest first.

The person's own programs see every finding. Code an agent runs sees only its own.

## List findings, a page at a time

Lists come back a page at a time. Ask for the next page with the page's cursor, until there
is none.

<!-- sample: python/guides/findings_recent.py -->
```python
import blackbox

bb = blackbox.connect()

cursor = None
while True:
    page = bb.findings.recent(limit=2, cursor=cursor)
    for finding in page.items:
        print(f"{finding.severity} ({finding.tier}): {finding.title}")
    if not page.next_cursor:
        break
    cursor = page.next_cursor
```

<!-- sample: typescript/guides/findings_recent.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

let cursor: string | null = null;
for (;;) {
  const page = await bb.findings.recent({ limit: 2, cursor });
  for (const finding of page.items) console.log(`${finding.severity} (${finding.tier}): ${finding.title}`);
  if (!page.nextCursor) break;
  cursor = page.nextCursor;
}
```

<!-- output: findings_recent -->
```text
high (verified): Install script from a known malware host
medium (community): Package published yesterday
low (custom): Shell history read
```

A short page does not mean the end: stop only when `next_cursor` (`nextCursor`) is empty.

Or let the client follow the cursors for you: `for finding in bb.findings.recent().iter_all():` in Python, and
`for await (const finding of (await bb.findings.recent()).iterAll())` in TypeScript. Every list page has it.

## What a finding holds

| Field | What it holds |
|---|---|
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `tier` | where the rule comes from: `verified` (Umanitek's checked threat graph), `community` (the open community graph: these only flag), `heuristic` (Blackbox's built-in pattern checks), `local` (Blackbox's own protections on this machine, such as protected files and its own settings) or `custom` (a rule added on this machine). Of the two graphs, only verified findings may block |
| `title` and `advice` | what was found, and what to do, for the person |
| `decision` | what Blackbox did: allowed, flagged or blocked |
| `agent`, `project`, `session` | which agent, in which project and session |
| `occurrence` | the id of this one time it happened (see below) |

Every field is in the [reference](reference/records.md#finding).

## One finding, and the conversation around it

| Python | TypeScript | What it does |
|---|---|---|
| `bb.findings.get(id)` | `bb.findings.get(id)` | one finding |
| `bb.findings.occurrence(id)` | `bb.findings.occurrence(id)` | one time it happened |
| `bb.findings.occurrence(id, conversation=True)` | `bb.findings.occurrence(id, { conversation: true })` | the same, with the conversation around it |

The conversation around a finding is the person's own words, the agent's replies and the tool
output. Blackbox guards it more strictly than anything else:

- only the person's own programs may ask for it, and only while the person's
  [conversation-text setting](settings.md#conversation-text) allows that program;
- every read is written to the audit trail **before** it is answered;
- it is never cached.

When the setting does not allow it, the call raises an error with the code
[`conversation_text_off`](errors/conversation_text_off.md). Read the finding without its
conversation instead.

## Next

- [Follow events](events.md): be told about new findings as they happen.
- [Example: a live findings monitor](../../sdk/example_apps/python/findings_monitor.py).
