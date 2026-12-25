# Check an action

Ask Blackbox about an action just before your program does it, and do what the answer says.

## The call

```text
check(tool, args, cwd)
```

- `tool` is the tool's name. For a shell command, use `"bash"`. Blackbox also reads `shell`,
  `terminal` and `exec` as commands. For writing a file, use `"write_file"`.
- `args` are the tool's arguments, exactly as you will run them. That is
  `{"command": "..."}` for a command, and `{"path": "...", "content": "..."}` for a file write.
- `cwd` is the folder the action runs in, so Blackbox can work out relative paths.

`check()` always returns a verdict. It does not raise an error because Blackbox failed.

## Act on the answer

This sample asks before installing a package, and handles each of the four decisions.

<!-- sample: python/basics/check_command.py -->
```python
import os

import blackbox

bb = blackbox.connect(as_agent=True)


def may_run(command: str) -> bool:
    """Ask Blackbox about a command before running it. True means go ahead."""
    verdict = bb.check("bash", {"command": command}, cwd=os.getcwd())
    if verdict.decision == "block":
        print("Blocked:", verdict.message)
        return False
    if verdict.decision == "ask":
        print("Waiting for the person to answer.")
        return False
    if verdict.decision == "flag":
        print("Allowed, with a warning:", verdict.message)
        for finding in verdict.findings:
            print(f"- {finding.severity}: {finding.title}")
    return True


print("run it:", "yes" if may_run("npm install left-pad") else "no")
```

<!-- sample: typescript/basics/check_command.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });

/** Ask Blackbox about a command before running it. True means go ahead. */
async function mayRun(command: string): Promise<boolean> {
  const verdict = await bb.check("bash", { command }, { cwd: process.cwd() });
  if (verdict.decision === "block") {
    console.log("Blocked:", verdict.message);
    return false;
  }
  if (verdict.decision === "ask") {
    console.log("Waiting for the person to answer.");
    return false;
  }
  if (verdict.decision === "flag") {
    console.log("Allowed, with a warning:", verdict.message);
    for (const finding of verdict.findings) console.log(`- ${finding.severity}: ${finding.title}`);
  }
  return true;
}

console.log("run it:", (await mayRun("npm install left-pad")) ? "yes" : "no");
```

When Blackbox flags the package, you will see something like:

<!-- output: check_command -->
```text
Allowed, with a warning: This package is new; check it before you rely on it.
- medium: New package with few downloads
run it: yes
```

## Options

| Python | TypeScript | Default | What it does |
|---|---|---|---|
| `cwd` | `cwd` | `""` | the folder the action runs in |
| `timeout` (seconds) | `timeoutMs` (milliseconds) | the client's | how long to wait for this verdict |
| `on_unavailable` | `onUnavailable` | the client's (`"allow"`) | what to do if Blackbox is not running: `"allow"` or `"block"` |

A `check()` is never sent twice, even after a timeout.

## Good habits

- Check right before the action, with the exact arguments you will run. A changed command
  needs a new check.
- Do not keep verdicts for later. Rules change, and so does the person's choice.
- Treat `block` and `ask` as "do not run it now".
- An `ask` is a question put to the person. Blackbox does not answer `ask` from `check()` yet; handle it anyway. When
  it does, `verdict.ask_id` (`askId`) names the question, and its answer shows in `bb.permissions.asks.list()`: that
  ask's `state` becomes `allowed`, `denied` or `expired`. Run the action only after `allowed`, and check it again
  then. [`bb.agent()`'s guard](protect-your-agent.md) does this wait for you.
- Show the `message` to the person. It is written for them.

## Next

- [Protect your own agent](protect-your-agent.md): let the SDK do these checks for every action of your bot.
- [Verdicts and failures](concepts.md): every field of a verdict, and what happens when Blackbox
  cannot judge an action.
