# Follow events

> **Which Blackbox.** Events come from the Blackbox release this SDK ships in, or a newer one; older
> releases send none. Everything on this page also works against the
> [test engine](testing.md#run-these-pages-against-the-test-engine).

`bb.events` tells your program what happens in Blackbox, in order. Each event has:

| Field | What it holds |
|---|---|
| `kind` | what happened (below) |
| `summary` | one line for the person |
| `ref` | the id of what it is about (for a finding, the id of the rule that matched: the same every time that rule matches) |
| `at` | when, in seconds since 1970 |
| `cursor` | the event's place in the log: keep it to carry on from there later |
| `outcome` | how an `ask.answered` or `approval.done` closed (see below); "" on every other kind |

## Which events Blackbox sends

| Kind | When | `ref` | Who sees it |
|---|---|---|---|
| `finding` | a new finding is written | the matched rule's id | the person's programs; an agent its own |
| `ask.waiting` | an agent asks for a permission | the ask's id | the person's programs; that agent's own session |
| `ask.answered` | that ask closed: the person answered it, or nobody did in time | the ask's id | the same |
| `approval.waiting` | a change is held for the person | the approval's id | the person's programs only |
| `approval.done` | that change closed: approved, denied, or ended unanswered | the approval's id | the person's programs only |
| `gap` | events were missed (see [below](#gaps-when-events-were-missed)) | | every reader |

Every ask and every held change ends with its closing event, however it closed, so code waiting on one always hears
it close. The event's `outcome` says how:

| Kind | `outcome` | Meaning |
|---|---|---|
| `ask.answered` | `answered` | the person answered the ask |
| `ask.answered` | `expired` | nobody answered in time: the ask is closed as a deny |
| `approval.done` | `approved` | the person approved the change: it is applied when its request is sent again |
| `approval.done` | `denied` | the person denied it |
| `approval.done` | `expired` | nobody answered in time: the change is not applied |
| `approval.done` | `dropped` | more changes were waiting than Blackbox keeps, and this was the oldest: it is not applied |

Do not use `ref` to drop repeats: two findings of the same rule carry the same `ref`, so you would lose the second
one. Each event has its own `cursor`: use that to tell events apart.

An ask's summary names only the agent and the permission. Read the ask itself (`bb.permissions.asks.list()`) or the
held change (`bb.approvals.get(id)`) for the rest. Write your code so it ignores a kind or an outcome it does not
know: a newer Blackbox may send more.

## Stream events, and carry on where you stopped

A stream gives you every event after a cursor, and waits for the next one. Save each event's
cursor; the next run starts right after it, so it misses nothing and repeats nothing.

<!-- sample: python/guides/events_stream.py -->
```python
from pathlib import Path

import blackbox

SAVED = Path("events.cursor")

bb = blackbox.connect()
cursor = SAVED.read_text(encoding="utf-8-sig").strip() if SAVED.exists() else None

stream = bb.events.stream(cursor=cursor)
for count, event in enumerate(stream, start=1):
    if event.kind == "gap":
        print("Some events were missed while this program was away.")
    else:
        print(f"{event.kind}: {event.summary}")
    SAVED.write_text(event.cursor, encoding="utf-8")
    if count == 3:
        stream.close()
```

<!-- sample: typescript/guides/events_stream.ts -->
```ts
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import * as blackbox from "@umanitek/blackbox";

const SAVED = "events.cursor";

const bb = await blackbox.connect();
const cursor = existsSync(SAVED) ? readFileSync(SAVED, "utf8").trim() : null;

const stream = bb.events.stream({ cursor });
let count = 0;
for await (const event of stream) {
  count += 1;
  if (event.kind === "gap") {
    console.log("Some events were missed while this program was away.");
  } else {
    console.log(`${event.kind}: ${event.summary}`);
  }
  writeFileSync(SAVED, event.cursor, "utf8");
  if (count === 3) stream.close();
}
```

This run started from a cursor saved long ago:

<!-- output: events_stream -->
```text
Some events were missed while this program was away.
finding: Risky install script
finding: Package published yesterday
```

`stream.close()` ends the stream. Without it, the loop waits for new events for as long as your
program runs. While Blackbox is away, the stream waits too, and carries on from the same cursor
when Blackbox is back.

## Gaps: when events were missed

Blackbox keeps a limited number of events. If your saved cursor is older than what Blackbox
still has (your program was away a long time, or Blackbox's log was reset), the next events
start with one event of kind `gap`. It says events were missed; it never happens silently.
`gap_from` and `gap_to` say which part is missing.

When you see a gap, read what you need again (for example `bb.findings.list()`), then carry on.

## Call a function for each event

`bb.events.on(kind, handler)` calls your function for every event of that kind, in the
background. Use `"*"` for every kind.

<!-- sample: python/guides/events_on.py -->
```python
import threading

import blackbox

bb = blackbox.connect()
done = threading.Event()


def show(event):
    print("new finding:", event.summary)
    done.set()


subscription = bb.events.on("finding", show, cursor=None)
done.wait(timeout=10)
subscription.cancel()
```

<!-- sample: typescript/guides/events_on.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

await new Promise<void>((done) => {
  const subscription = bb.events.on("finding", (event) => {
    console.log("new finding:", event.summary);
    subscription.cancel();
    done();
  }, { cursor: null });
});
```

<!-- output: events_on -->
```text
new finding: Risky install script
```

By default, `on()` starts from now. The samples pass `cursor=None` (`{ cursor: null }`) to start
from the oldest event Blackbox still has. A subscription that does not listen to `"gap"` or
`"*"` keeps any gap in `subscription.gaps` and logs a warning.

While Blackbox is away, a subscription waits and goes on from the same cursor. Any other error
(for example the key is refused) ends the subscription, and only the subscription: Python logs it
and its background thread ends; TypeScript keeps it in `subscription.error`, logs it once and
resolves `subscription.done`, so your program keeps running.

## Read one page

`bb.events.read(cursor=cursor)` (`bb.events.read({ cursor })` in TypeScript) returns one page of events
and does not wait. `read(cursor="now")` (`read({ cursor: "now" })`) returns no events and a cursor for this moment: save it to
follow only what happens from now on. Unlike a stream, `read()` raises an error when Blackbox is
not running.

## A whole program

The [live findings monitor](../../sdk/example_apps/python/findings_monitor.py)
([TypeScript](../../sdk/example_apps/typescript/findings_monitor.ts)) puts this page together: it follows events
from now, prints each new finding, and says when events were missed.

## Who sees what

The person's own programs see every event. Code an agent runs sees only what
concerns that agent: the findings about its own actions.
