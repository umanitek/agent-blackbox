# Verdicts and failures

## A verdict

Every `check()` returns a verdict. These are the fields you will use most:

| Field | What it holds |
|---|---|
| `decision` | `allow`, `flag`, `ask` or `block` (see below) |
| `checked` | `true` when Blackbox judged the action; `false` when it could not |
| `message` | a sentence for the person about what was found |
| `reason` | a short code for your program, when `checked` is `false` |
| `findings` | what Blackbox found: each has a `severity`, a `title`, a `tier` and `advice` |

## The four decisions

| Decision | What it means | What your program does |
|---|---|---|
| `allow` | Nothing was found | Go ahead |
| `flag` | Something is worth a look, but it is not blocked | Go ahead, and show the `message` |
| `ask` | The person must decide first | Wait. Do not run it now |
| `block` | Blackbox refuses this action | Do not run it. Show the `message` |

Handle `ask` in your code now. Blackbox does not answer `ask` from `check()` yet, but a newer Blackbox may, and
code that treats an unknown decision as "do not run it" stays safe.

Each finding has a `tier`, which says where its rule comes from (all five are in [Read findings](findings.md)).
Of the two threat graphs, only Umanitek's checked graph (`verified`) may block; a finding from the open community
graph (`community`) can only flag. Blackbox's own protections on this machine (`local`) may block too.

## When Blackbox cannot judge

Blackbox is built so that if it breaks, the agent keeps working. This is called **fail-open**.
The SDK keeps that promise, but it never pretends an action was checked when it was not.

| What happened | `decision` | `checked` |
|---|---|---|
| Blackbox judged it | its verdict | `true` |
| Blackbox is not running | your `on_unavailable` choice: `allow` (fail-open, the default) or `block` | `false` |
| Blackbox was reached but gave no proper answer (too late, an error, a broken reply) | `block` | `false` |
| Blackbox was reached, then the connection dropped before the answer (`EngineConnectionLost`) | `block` | `false` |

The last two rows are on purpose. When Blackbox was asked and did not answer properly, the safe
choice is to refuse. A dropped connection is not the same as "not running": Blackbox may have
been part way through judging the action.

**`checked: true` does not mean "clean".** It means Blackbox judged the call, not that the threat graph
was asked. The graph can stop answering for a short time, for example while its store restarts. Until it
answers again:

- a listed address, file hash or wallet can pass without a finding;
- a package gets a finding that says it was not checked.

How your app can tell:

- **The person's own program** (owner) reads `bb.threats.status()` after the check. Its `lookups.state` is `live`
  when the last lookup was answered; any other word means a check may have run without the full graph. The
  reading can be up to 10 seconds old. The `state` beside it is about the last sync and does not tell you this.
- **Code an agent runs** gets no `lookups`. It can ask for one value with `bb.threats.lookup(value)`, which
  raises [`graph_unavailable`](errors/graph_unavailable.md) when the graph cannot tell.

A later version will make the meaning of `checked` stricter, so do not build on `true` meaning "clean".

This is what a dropped connection looks like (the test engine drops it on purpose):

<!-- sample: python/basics/connection_lost.py -->
```python
import blackbox

bb = blackbox.connect(as_agent=True)
verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision)
print("checked:", "yes" if verdict.checked else "no", "-", verdict.reason)
```

<!-- sample: typescript/basics/connection_lost.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision);
console.log("checked:", verdict.checked ? "yes" : "no", "-", verdict.reason);
```

<!-- output: connection_lost -->
```text
decision: block
checked: no - engine_connection_lost
```

If you want **fail-closed** (nothing runs without Blackbox's verdict), pass `on_unavailable="block"`
(`onUnavailable: "block"` in TypeScript). Pass it to `connect()` to set it for every check, or to
one `check()` to set it for that call only.

## Seeing it for yourself

This sample runs with no Blackbox at all. `connect()` still returns a client, and the two checks
show fail-open and fail-closed side by side.

<!-- sample: python/basics/fail_open.py -->
```python
import blackbox

bb = blackbox.connect(as_agent=True)
if not bb.running:
    print("Blackbox is not running.")
print("protection:", bb.health().state)

verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision, "(checked)" if verdict.checked else "(not checked)")

strict = bb.check("bash", {"command": "ls"}, on_unavailable="block")
print("fail-closed decision:", strict.decision)
```

<!-- sample: typescript/basics/fail_open.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
if (!bb.running) console.log("Blackbox is not running.");
console.log("protection:", (await bb.health()).state);

const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision, verdict.checked ? "(checked)" : "(not checked)");

const strict = await bb.check("bash", { command: "ls" }, { onUnavailable: "block" });
console.log("fail-closed decision:", strict.decision);
```

<!-- output: fail_open -->
```text
Blackbox is not running.
protection: off
decision: allow (not checked)
fail-closed decision: block
```

## A check is a promise, not a wall

`check()` protects a program that asks first and then does what the answer says. It is
cooperative. It is not the thing that stops an agent.

- A program that skips the check, or ignores the answer, is not stopped by `check()`.
- What stops an agent is Blackbox itself: its hooks inside each agent and its sandbox around
  them. Those work whether or not anyone calls the SDK.
- So use `check()` to make your own program behave well and to explain decisions to the person.
  Do not build a security boundary on it.

## Who may do what

Blackbox decides each program's scope and holds it to these rules; the test engine enforces them
the same way.

| Scope | Who has it | May | May never |
|---|---|---|---|
| owner | the person's own programs | read everything; tighten protection; ask for a weaker setting, which waits for the person's yes | skip the person's approval |
| agent | code an agent runs | check; read its own findings; ask for a permission | change anything |

Blackbox decides the scope, not your program. See [Connect](connect.md).
