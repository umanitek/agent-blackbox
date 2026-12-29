# Connect

One call connects your program to Blackbox. There is no token to copy and nothing to paste.
Which call you make depends on who runs your code.

| Your code runs… | Call | You get |
|---|---|---|
| as the person's own program (a script, a tool, a companion app) | `connect()` | a `Client`, with **owner** scope |
| inside an agent (code the agent runs, a bot, a plugin) | `connect(as_agent=True)` | an `AgentClient`, with **agent** scope |

## Your own program

<!-- sample: python/basics/connect_owner.py -->
```python
import blackbox

bb = blackbox.connect()
print("scope:", bb.scope)
print("protection:", bb.health().state)
```

<!-- sample: typescript/basics/connect_owner.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();
console.log("scope:", bb.scope);
console.log("protection:", (await bb.health()).state);
```

<!-- output: connect_owner -->
```text
scope: owner
protection: on
```

The client reads the key file Blackbox wrote for the person's programs. Owner
scope can read everything and change settings, and a change that makes protection weaker waits
until the person says yes.

If your program runs inside an agent's sandbox, Blackbox refuses it the key file. You then get
agent scope, even from `connect()`.

On Windows, owner scope is not supported yet: the client can not check that the key file is readable by you alone,
so it never reads it. `connect()` gives agent scope there, and `bb.owner_unavailable` (`ownerUnavailable` in
TypeScript) says why. It is `""` wherever owner scope works.

Without a key it may use (a sandbox refused it, Windows, a key file others can read, or none), `connect()` still
gives you a `Client`, and `bb.scope` is `"agent"`. What an agent may do still works (`check`, its own findings and
events, asking for a permission). An owner call, such as `bb.settings.get()`, raises `NotAuthorized` at once, and its
message says why (`bb.owner_unavailable`, or "no owner key this program may use"). So check `bb.scope == "owner"`
before you rely on owner calls.

## Code an agent runs

<!-- sample: python/basics/connect_agent.py -->
```python
import blackbox

bb = blackbox.connect(as_agent=True)
print("scope:", bb.scope)
verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision)
```

<!-- sample: typescript/basics/connect_agent.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
console.log("scope:", bb.scope);
const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision);
```

<!-- output: connect_agent -->
```text
scope: agent
decision: allow
```

### Is the listener Blackbox?

An agent connection holds no key, so it can not ask the engine to sign a nonce as an owner connection does. Before
your agent code takes an answer as Blackbox's, it can prove that the process listening on the port is the engine
Blackbox recorded in its home:

```python
proof = blackbox.prove_listener(9700)       # Python
```

```ts
const proof = blackbox.proveListener(9700); // TypeScript
```

| Answer | Means | Take the answer? |
|---|---|---|
| `proven` | the one process on the port is the recorded engine, started no later than its record | yes |
| `not-ours` | another process holds the port | no |
| `could-not-tell` | no record, no listener, two holders, or on macOS no lookup installed in that home | no |
| `unchecked` | this OS has no way to tell (Windows) | your choice; say so |

On Linux the proof reads `/proc`. On macOS it asks the lookup Blackbox installs beside its hook runner, run with the
interpreter Blackbox recorded; with no lookup there it can not tell, and never answers `unchecked`.

The macOS and Linux lookup is a short program. On a busy computer it can take longer than the 2 seconds
`proveListener` gives it, and the answer is then `could-not-tell`. TypeScript code that runs inside an agent should use
`proveListenerInTime` instead. It waits up to the time you give it without blocking the event loop, and answers
`timed-out` when no answer came:

```ts
const proof = await blackbox.proveListenerInTime(9700, 5000); // TypeScript
```

`timed-out` says nothing about the listener. Do not go on as if Blackbox were absent: ask again, or refuse the action.

An agent client sends no secret at all. Blackbox works out which agent is
asking from the connection itself. Agent scope may check actions, read its own findings and ask
for a permission. It can never change anything, so an agent cannot loosen its own rules.

## When Blackbox is not running

`connect()` still gives you a client. It does not raise an error.

- `bb.running` is false, and `bb.health().state` is `"off"`.
- `check()` follows your fail-open choice (see [Verdicts and failures](concepts.md)).
- Any other call tries to connect again. If Blackbox is still not there, that call raises
  `EngineNotRunning`. If Blackbox was reached but the connection dropped before the answer, it
  raises `EngineConnectionLost`.

When Blackbox starts later, the next call connects by itself.

While Blackbox is starting (the few seconds before it is ready), `connect()` gives you a client the same way, and
`bb.health().state` is `"starting"`. If the connection drops later, for example while Blackbox restarts, the client
keeps its scope: a client that connected as the owner still reads `bb.scope == "owner"`, and its next call connects
again with the same key.

## How Blackbox is found

`connect()` looks in this order and stops at the first one that applies:

1. the `home` you pass, for example `connect(home="/path/to/blackbox-home")`;
2. the `BLACKBOX_HOME` environment variable;
3. Blackbox on port 9700, or on `port`, or on `BLACKBOX_PORT`. The client then checks that the
   home this answer names really belongs to that port.

Before an owner client sends its key, Blackbox must prove it is the engine written in that home.
A program that took the port cannot prove that, so it never sees the key.

## Errors from connect()

Only two things make `connect()` raise. Both mean something is wrong, not just switched off.

| Error | What it means | What to do |
|---|---|---|
| `EngineIdentityUnproven` | Something on the port answers like Blackbox and could not prove it is | Do not trust that port. Check what is running on it |
| `EngineTooOld` | Blackbox is older than this SDK needs | Update Blackbox to the release this SDK ships in, or newer (`MIN_ENGINE_VERSION`) |

Every error has a `code` and a `message`; each code has a [help page](errors/README.md). It may also have a `doc_url` (`docUrl` in TypeScript),
a link to help on that error, and a `request_id` (`requestId`). Quote the `request_id` when you
report a problem.

When Blackbox restarts, its key changes. The client notices, reads the new key once and retries.

Every request says which client sent it: a `Blackbox-Client` header (`python/0.1.0` or `ts/0.1.0`) and a matching
`User-Agent`. Blackbox writes the client into the audit rows it keeps about SDK use (for example, each read of a
conversation's text), so the person can see which program and which SDK version asked.

## Options

| Python | TypeScript | Default | What it does |
|---|---|---|---|
| `home` | `home` | found for you | which Blackbox home to use |
| `port` | `port` | 9700 | which port to ask |
| `as_agent` | `asAgent` | `False` | connect as code an agent runs |
| `timeout` (seconds) | `timeoutMs` (milliseconds) | 5 seconds | how long to wait for each answer |
| `read_retries` | `readRetries` | 2 | how many times a read is asked again after a passing failure |
| `retry_backoff` (seconds) | `retryBackoffMs` (milliseconds) | 0.25 seconds | the first pause before a retry; it doubles each time, up to 4 seconds, and each pause is a random wait up to it |
| `retry_budget` (seconds) | `retryBudgetMs` (milliseconds) | 10 seconds | the most one read waits in all for its retries |
| `on_unavailable` | `onUnavailable` | `"allow"` | what `check()` does when Blackbox is not running: `"allow"` or `"block"` |

Only reads are retried. A change and a `check()` are never sent twice.

When Blackbox asks the client to wait (a `Retry-After` on a busy or rate-limited answer), the client waits exactly
that long before it asks again. If that wait would take the read past `retry_budget`, the client does not wait: it
raises the error at once, and the error's `retry_after` (`retryAfter`) says how many seconds Blackbox asked for.
The client reads a `Retry-After` as whole seconds (up to a day) or an HTTP date; any other value is ignored, and
the client's own backoff applies.

## Async Python

Use `bb = await blackbox.connect_async()`. Every call then returns something to `await`, with
the same names. The TypeScript client is always async.

The async client is typed: your editor and type checker see each call's real answer (`await bb.findings.list()` is a
`Page` of `Finding`), and `connect_async(as_agent=True)` gives an `AsyncAgentClient`, which has no owner namespaces.
A change that waits for the person is awaited too: `done = await change.wait()` keeps the rest of your program running
while they decide.

## Safety

- The key stays in memory. The client never writes it, logs it or puts it in an error, and
  printing the client does not show it.
- The client only talks to 127.0.0.1.
