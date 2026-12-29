# Test your code

The test engine is a small stand-in for Blackbox. It runs inside your test, needs no Blackbox
install, and never touches the real one. It speaks the same API, so code that works against it
works against Blackbox.

- Python: `from blackbox.testing import FakeEngine`
- TypeScript: `import { FakeEngine } from "@umanitek/blackbox/testing"`

## Run these pages against the test engine

On a computer with no Blackbox running, a sample from these pages finds none, so its checks come back
`allow (not checked)`. To see what the page shows, start a test engine and run the sample with
`BLACKBOX_HOME` pointing at the test engine's home. Save this next to the samples:

<!-- sample: python/testing/run_with_test_engine.py -->
```python
import os
import subprocess
import sys

from blackbox.models import Finding, Verdict
from blackbox.testing import FakeEngine

page_sample = sys.argv[1]
finding = Finding(id="f-1", category="fileaccess", severity="critical", title="Access to a user-protected path")
with FakeEngine() as engine:
    engine.script_check(Verdict(decision="flag", findings=(finding,)))
    environment = {**os.environ, "BLACKBOX_HOME": str(engine.home)}
    subprocess.run([sys.executable, page_sample], env=environment, check=True, timeout=60)
```

<!-- sample: typescript/testing/run_with_test_engine.ts -->
```ts
import { spawn } from "node:child_process";
import { once } from "node:events";
import { FakeEngine } from "@umanitek/blackbox/testing";

const pageSample = process.argv[2]!;
const engine = await FakeEngine.start();
try {
  const finding = { id: "f-1", category: "fileaccess", severity: "critical", title: "Access to a user-protected path" };
  engine.scriptCheck({ decision: "flag", checked: true, findings: [finding] });
  const child = spawn(process.execPath, [...process.execArgv, pageSample], {
    stdio: "inherit",
    env: { ...process.env, BLACKBOX_HOME: engine.home },
  });
  await once(child, "exit");
} finally {
  await engine.close();
}
```

Then run any sample through it:

```sh
python run_with_test_engine.py quickstart.py      # or: node run_with_test_engine.ts quickstart.ts
```

<!-- output: run_with_test_engine -->
```text
flag
critical: Access to a user-protected path
```

Change the scripted verdict to try another answer. In your own tests, you can skip the second
program: use `engine.connect()`, as the next section shows.

## A test engine in action

<!-- sample: python/testing/fake_engine.py -->
```python
from blackbox.models import Verdict
from blackbox.testing import FakeEngine

with FakeEngine() as engine:
    engine.script_check(Verdict(decision="block", message="Blocked by the test engine."))
    bb = engine.connect()
    print("check:", bb.check("bash", {"command": "ls"}).decision)

    engine.hold_changes = True
    engine.answer_held = "approved"
    change = bb.settings.set(mode="audit")
    print("held for the person:", change.approval.state)
    print("after the yes:", change.wait(timeout=5).value.mode)

    engine.fail_next("settings.get")
    print("read, retried once:", bb.settings.get().mode)
```

<!-- sample: typescript/testing/fake_engine.ts -->
```ts
import { FakeEngine } from "@umanitek/blackbox/testing";

const engine = await FakeEngine.start();
try {
  engine.scriptCheck({ decision: "block", checked: true, message: "Blocked by the test engine." });
  const bb = await engine.connect();
  console.log("check:", (await bb.check("bash", { command: "ls" })).decision);

  engine.holdChanges = true;
  engine.answerHeld = "approved";
  const change = await bb.settings.set({ mode: "audit" });
  console.log("held for the person:", change.approval?.state);
  console.log("after the yes:", (await change.wait({ timeoutMs: 5000 })).value?.mode);

  engine.failNext("settings.get");
  console.log("read, retried once:", (await bb.settings.get()).mode);
} finally {
  await engine.close();
}
```

<!-- output: fake_engine -->
```text
check: block
held for the person: waiting
after the yes: audit
read, retried once: audit
```

## What you can set

| Python | TypeScript | What it does |
|---|---|---|
| `FakeEngine()` (a `with` block) | `await FakeEngine.start()` … `await engine.close()` | start it with a fresh home of its own, and remove it after |
| `engine.connect()` | `await engine.connect()` | a client connected to it (pass `as_agent=True` / `{ asAgent: true }` for agent scope) |
| `script_check(verdict)` | `scriptCheck(verdict)` | every check answers this verdict |
| `hold_changes = True` | `holdChanges = true` | every change waits for the person, as a weakening change does |
| `answer_held = "approved"` | `answerHeld = "approved"` | answer held changes at once, as if the person did (`"denied"` for no) |
| `keys` | (kept inside) | the Idempotency-Keys the fake has seen: a change sent again with its key answers its first outcome, marked replayed |
| `script_job(id, states)` | `scriptJob(id, states)` | `jobs.get` of that job answers the states one per read, then the last again |
| `fail_next(operation)` | `failNext(operation)` | the next call of that operation fails once, so you can test retries (`retry_after=` / a fourth argument adds a `Retry-After`; `code=` / a fifth sets the error code, `"engine_starting"` to play an engine still starting) |
| `answer(operation, record)` | `answer(operation, record)` | what any other operation answers (a record; a list of them for a list operation). Until you script one it answers the spec's example: every field, empty values |
| `example(operation)` | `example(operation)` | that example, to change one field and script it back |
| `changes` | `changes` | every change answered that way, as `(operation, body)` in order, so you can check what your code sent |
| `add_finding(finding)` | `addFinding(finding)` | add a finding: the finding lists show it, and it is sent as a `finding` event |
| `emit(kind, ref, summary)` | `emit(kind, ref, summary)` | add one event to the log. A real Blackbox sends only `finding` (and `gap`) today, so emit another kind only to test that your code ignores it |
| `max_events`, `reset_events()` | `maxEvents`, `resetEvents()` | how many events are kept; lose the log, so a saved cursor reads a `gap` first |
| `approve(id)`, `deny(id)` | `approve(id)`, `deny(id)` | answer a held change as the person would |
| `swap_in_impostor()` | (Python only) | stop, and let another program take the port: tests that your client never sends a credential to it |
| `stop()` | `await stop()` | stop answering, as if Blackbox went away |

## What the test engine does not do

It answers checks with the verdict you script; it does not judge actions. Test your own logic
with it, not Blackbox's rules.

It takes an ask for any permission name, from any program. Blackbox takes one only from code an agent runs, for a
permission that is set to ask ([An agent asks for a permission](permissions.md#an-agent-asks-for-a-permission)).

It serves every operation of the API but three. The ones with a behaviour of their own are listed in `OWN`; every
other one answers the spec's example (every field, empty values) until you script it with `answer()`, never real
data. So `approvals.pair` answers "paired" for any key: pairing's real rules are only in Blackbox.

The three it does not serve are the person's own yes: `approvals.answer`, `approvals.challenge` and
`approvals.confirm` answer 501, each with its reason in `NOT_SERVED`. Call `approve(id)` or `deny(id)` as the person
would.
