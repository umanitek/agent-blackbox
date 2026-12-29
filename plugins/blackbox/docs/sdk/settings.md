# Settings, protection and the threat graph

These are the person's own programs' calls. Code an agent runs can read none of them except the
threat graph's status and a lookup.

## Read the settings

<!-- sample: python/guides/settings_view.py -->
```python
import blackbox

bb = blackbox.connect()

settings = bb.settings.get()
print("mode:", settings.mode)
print("conversation text:", settings.conversation_text)
```

<!-- sample: typescript/guides/settings_view.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

const settings = await bb.settings.get();
console.log("mode:", settings.mode);
console.log("conversation text:", settings.conversation_text);
```

<!-- output: settings_view -->
```text
mode: block
conversation text: off
```

| Setting | What it means |
|---|---|
| `mode` | `block`: Blackbox stops what it must. `audit`: it records only, and blocks nothing |
| `block_severity` | the lowest severity that is blocked: `info`, `low`, `medium`, `high` or `critical` |
| `notifications` | which notifications Blackbox shows the person, whole: the switches, quiet hours, details, the most a minute, the agents never shown. A change names only the fields it changes (`NotificationPolicyChange`); muting an agent or turning notices off waits for the person |
| `conversation_text` | who may read the conversation around a finding (below) |

## Change the settings

`bb.settings.set(...)` changes only the settings you name. A change that lowers protection
(switching to `audit`, raising `block_severity`) is held for the person: see
[held changes](permissions.md#held-changes).

## Conversation text

When Blackbox finds something in an agent's work, it may keep the conversation around it: the
person's messages, the agent's replies and the tool output. That is the person's own words, so
the person decides who may read it, with the `conversation_text` setting:

| Value | Who may read it |
|---|---|
| `off` | no program (the default) |
| `this-dashboard` | only Blackbox's own dashboard, in the person's paired browser |
| `on` | any of the person's own programs, for 24 hours; then it goes back by itself to what it was before |

In Blackbox:

- each step up (from `off` towards `on`) waits for the person's yes; each step down applies at
  once, and Blackbox keeps a history of every choice;
- every read of conversation text is written to the audit trail before it is answered;
- code an agent runs can never read it, whatever the setting, and nor can a program Blackbox
  cannot place ([`caller_unverified`](errors/caller_unverified.md)).

A program that asks while the setting does not allow it gets
[`conversation_text_off`](errors/conversation_text_off.md). Do not ask your users to turn the
setting on just to make that error go away: build your feature so it works without the text.

## Stop and start Blackbox

| Python | TypeScript | What it does |
|---|---|---|
| `bb.protection.get()` | `bb.protection.get()` | whether the person stopped Blackbox, and since when |
| `bb.protection.set(stopped=True)` | `bb.protection.set({ stopped: true })` | stop Blackbox (this waits for the person) |
| `bb.protection.set(stopped=False)` | `bb.protection.set({ stopped: false })` | turn protection back on (this applies at once) |

## The threat graph

Blackbox judges actions against a threat graph it keeps on this machine.

| Python | TypeScript | What it does |
|---|---|---|
| `bb.threats.status()` | `bb.threats.status()` | how current the local copy is (any program may ask) |
| `bb.threats.lookup(value)` | `bb.threats.lookup(value)` | what the graph says about one exact value, such as a domain (any program may ask) |
| `bb.threats.sync()` | `bb.threats.sync()` | bring the local copy up to date; returns a job |
| `bb.threats.accept_listing()` | `bb.threats.acceptListing()` | accept that some verified records are gone (waits for the person) |
| `bb.jobs.get(id)` | `bb.jobs.get(id)` | how a long call, such as a sync, is going |
| `bb.jobs.wait(id, on_progress=…)` | `bb.jobs.wait(id, { onProgress })` | follow a job to its end; it calls you with each new state |
| `bb.jobs.watch(id)` | `bb.jobs.watch(id)` | each new state of a job, as an iterator (`async for` from `connect_async()`, `for await` in TypeScript; each step off the event loop) |

A job says how far it is (`progress`, 0 to 1, or nothing when it can not tell) and what it is doing (`message`).
`wait` asks again with growing pauses (half a second at first, then up to 5 seconds), so a long sync is not asked
every half second for an hour. It returns the job when it is done, raises the job's own error when it failed (for
example `graph_unavailable`), and returns the job still running when `timeout` (`timeoutMs`) passes first. A job
Blackbox no longer knows, after a restart, is `NotFound`.

Every argument and field is in the [reference](reference/README.md).
