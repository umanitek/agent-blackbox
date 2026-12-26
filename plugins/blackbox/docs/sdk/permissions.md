# Permissions, asks and approvals

Blackbox lets the person decide what each agent may do: reach the network, read a folder, run
an administrator command. Each such **permission** is set to allow, ask or block, for some or
all agents. This page covers three things that fit together:

- **permissions**: what each agent may do;
- **asks**: an agent asking for a permission it does not have;
- **held changes and approvals**: a change that lowers protection waits for the person.

## An agent asks for a permission

Code an agent runs cannot change its own permissions. It can ask, and the person answers.

Two things must be true, or the ask is refused:

- **An agent runs the code.** Save the sample as `ask.py` (or `ask.ts`) and tell your agent, for example Claude Code,
  to run `python ask.py` (or `node ask.ts`). Run it yourself and it ends in [`NotAuthorized`](errors/not_authorized.md):
  Blackbox takes an ask only from a program that one of your agents started.
- **The permission is set to ask for that agent.** `bb.permissions.list()` gives each permission's name and setting.
  One that is already allowed or blocked is not asked for, and ends in [`InvalidRequest`](errors/invalid_request.md).
  `open-apps` (opening files in apps) is set to ask on a new install.

<!-- sample: python/guides/ask_permission.py -->
```python
import blackbox

bb = blackbox.connect(as_agent=True)

ask = bb.permissions.asks.request("open-apps", what="open report.pdf, so you can read the result")
print("asked for:", ask.capability)
print("state:", ask.state)
print("my open asks:", len(bb.permissions.asks.list().items))
```

<!-- sample: typescript/guides/ask_permission.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });

const ask = await bb.permissions.asks.request("open-apps", { what: "open report.pdf, so you can read the result" });
console.log("asked for:", ask.capability);
console.log("state:", ask.state);
console.log("my open asks:", (await bb.permissions.asks.list()).items.length);
```

<!-- output: ask_permission -->
```text
asked for: open-apps
state: waiting
my open asks: 1
```

`what` says what the agent wants to do and why. The person reads it before they answer, marked as the agent's own
words. Keep it short and honest: the person decides from it. `reason` is accepted too, but Blackbox does not show it
to the person yet, so put the why in `what`.

## Set and read permissions

These are the person's own programs' calls.

| Python | TypeScript | What it does |
|---|---|---|
| `bb.permissions.list(agent=…)` | `bb.permissions.list({ agent })` | each permission's setting for an agent (an agent may read its own) |
| `bb.permissions.set(capability, mode, agents=...)` | `bb.permissions.set(capability, mode, ...)` | set allow, ask or block; making it stricter applies at once, loosening waits for the person |
| `bb.permissions.asks.list()` | `bb.permissions.asks.list()` | the asks agents made (an agent sees only its own) |
| `bb.permissions.asks.answer(ask_id, answer, project=False)` | `bb.permissions.asks.answer(askId, answer, { project })` | answer an ask with one of its `answers`: `once`, `agent` (this kind of agent), `all` (every agent) or `deny`. `project` keeps an `agent` or `all` allow to the ask's project. Every allow waits for the person; a deny applies at once |
| `bb.permissions.asks.held_back()` | `bb.permissions.asks.heldBack()` | permissions Blackbox stopped asking about after the person said no several times |
| `bb.permissions.catalogue()` | `bb.permissions.catalogue()` | the permissions card: every permission, explained, with where each is set |
| `bb.permissions.clear(...)` | `bb.permissions.clear(...)` | remove one rule (removing a block or an ask waits for the person) |
| `bb.permissions.set_folder(path, access, agent=..., project=...)` | `bb.permissions.setFolder(path, access, { agent, project })` | keep a folder from agents: `none` (no read, no write) or `read` (read only); a new rule or a narrowing applies at once, a widening waits for the person |
| `bb.permissions.clear_folder(...)` | `bb.permissions.clearFolder(...)` | remove one folder rule (waits for the person) |
| `bb.permissions.accept_open_place(path=…)` | `bb.permissions.acceptOpenPlace({ path, row })` | accept a place this machine could not close to agents (waits for the person) |
| `bb.permissions.clear_open_place(...)` | `bb.permissions.clearOpenPlace(...)` | stop accepting such a place |
| `bb.agents.sessions.stop_for_restart(instance)` | `bb.agents.sessions.stopForRestart(instance)` | stop an agent still running with its old permissions, so it restarts with the new ones |

`bb.permissions.list()` gives the permission names. Every argument is in the [reference](reference/permissions.md).

## Held changes

Some changes lower protection: loosening a permission, protecting fewer files, switching
Blackbox to audit-only. The engine never applies those on a program's word
alone. It **holds** the change and asks the person, and your program gets a `Change` back:

- `change.applied` is true when it applied at once (it did not lower protection);
- otherwise `change.approval` says what is waiting, and `change.wait()` waits for the answer.

<!-- sample: python/guides/held_change.py -->
```python
import blackbox

bb = blackbox.connect()

change = bb.settings.set(mode="audit")
if change.applied:
    print("applied at once")
else:
    print("waiting for the person:", change.approval.summary)
    change = change.wait(timeout=120)
    print("after their yes, mode is:", change.value.mode)
```

<!-- sample: typescript/guides/held_change.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

let change = await bb.settings.set({ mode: "audit" });
if (change.applied) {
  console.log("applied at once");
} else {
  console.log("waiting for the person:", change.approval?.summary);
  change = await change.wait({ timeoutMs: 120_000 });
  console.log("after their yes, mode is:", change.value?.mode);
}
```

Here the test engine plays the person and says yes:

<!-- output: held_change -->
```text
waiting for the person: change protection settings
after their yes, mode is: audit
```

If the person says no, `wait()` raises [`ApprovalDenied`](errors/approval_denied.md). If nobody
answers in time, it raises [`ApprovalExpired`](errors/approval_expired.md). A held change is a
normal result, not an error. An approval covers that exact change and nothing else.

## Sending a change again

A change is never sent twice for you. If the connection drops before the answer comes, you can not tell whether
Blackbox applied it. Every change carries an `Idempotency-Key`. Send the same change again under the same key and it
is applied once: if the first one did reach Blackbox, you get its answer back and `change.replayed` is true.

In Python, put both sends inside `with bb.idempotency_key():`. In TypeScript, put them inside
`await bb.withIdempotencyKey(async () => { ... })`. A connection error from a change also names its key
(`error.idempotency_key`, `error.idempotencyKey`), so you can send that change again under it later.

- One key names one change. Another change under the same key, or the same change for another item (another
  agent, another ask), is refused with `idempotency_key_reused`.
- Blackbox keeps a key's answer for 10 minutes, in memory. After a restart, the same change applies again.
- A held change is not kept under its key. After the person says yes, the same change sent with its key applies, and
  only then is its answer kept.

## Approvals

| Python | TypeScript | What it does |
|---|---|---|
| `bb.approvals.list()` | `bb.approvals.list()` | the changes waiting for the person |
| `bb.approvals.get(id)` | `bb.approvals.get(id)` | one of them |
| `bb.approvals.challenge(id)` | `bb.approvals.challenge(id)` | the first step of approving in a terminal (`blackbox approve`) |
| `bb.approvals.confirm(id)` | `bb.approvals.confirm(id)` | its second step: approved only when the administrator step proved the person said yes |
| `bb.approvals.pairing()` | `bb.approvals.pairing()` | whether a companion app's key is paired, and where the person can confirm (`confirm_here`, `confirm_in_terminal`) |
| `bb.approvals.pair(key, proof=...)` | `bb.approvals.pair(key, { proof })` | a companion app pairs its key: at once when the key in force proves it, else held for the person |
| `bb.approvals.answer(id, approve=..., proof=...)` | `bb.approvals.answer(id, { approve, proof })` | the paired companion app's signed answer to one held change |

A program can never approve its own change by itself: the person's yes is always a step only
they can take. A companion app the person paired answers in their name with its own key:
- the person confirms the app's first key once, and a later key is proved with the key in force;
- each answer is an HMAC-SHA256, with that key, of `<approve|deny>:<id>:<route>:<body_sha256>`, the held
  change's own fields;
- Blackbox checks the process that sends a pairing or an answer: a process an agent started or drives is
  never the app.

The exact signatures, with test vectors, are in [Native clients](native-clients.md#4-a-companion-apps-signatures).
