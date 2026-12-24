# Protect your own agent

If you build your own agent or bot, `bb.agent(name)` puts its actions through the same checks
every protected coding agent gets. You choose a name, and every check carries it.

## Guard a function

Wrap the functions that act (run a command, send a request, move money). Blackbox checks each
call before it runs.

<!-- sample: python/guides/agent_guard.py -->
```python
import blackbox
from blackbox import errors

bb = blackbox.connect(as_agent=True)
agent = bb.agent("my-bot")


@agent.guard(tool="bash")
def run_shell(command: str) -> str:
    return f"ran: {command}"


try:
    print(run_shell("rm -rf build"))
except errors.Blocked as refused:
    print("Refused:", refused.message)
```

<!-- sample: typescript/guides/agent_guard.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
const agent = bb.agent("my-bot");

const runShell = agent.guard((command: string) => `ran: ${command}`, {
  tool: "bash",
  describe: (command) => ({ command }),
});

try {
  console.log(await runShell("rm -rf build"));
} catch (error) {
  if (!(error instanceof blackbox.Blocked)) throw error;
  console.log("Refused:", error.message);
}
```

When Blackbox blocks the command, you will see:

<!-- output: agent_guard -->
```text
Refused: This command deletes files.
```

What the guard does with each decision:

| Decision | The guarded call |
|---|---|
| `allow` or `flag` | runs |
| `block` | does not run; you get a `Blocked` error, with the verdict on it |
| `ask` | waits up to `ask_timeout` seconds for the person, and runs only if they say yes. Pass it to `bb.agent("my-bot", ask_timeout=30)` (`bb.agent("my-bot", { askTimeoutMs: 30000 })` in TypeScript). The default is 0: do not wait, so no answer means no |

In TypeScript, `describe` turns the function's arguments into what Blackbox reads (JavaScript can not
read a function's parameter names or defaults). In Python, the guard uses the argument names
(`command` above) for you: every argument the function runs with, a default the call left out
included, `**kwargs` as plain names, and never a method's `self`.

## Check one action yourself

<!-- sample: python/guides/agent_check.py -->
```python
import blackbox

bb = blackbox.connect(as_agent=True)
agent = bb.agent("my-bot")

verdict = agent.check("http", {"url": "https://example.invalid/prices"})
print("decision:", verdict.decision)
```

<!-- sample: typescript/guides/agent_check.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
const agent = bb.agent("my-bot");

const verdict = await agent.check("http", { url: "https://example.invalid/prices" });
console.log("decision:", verdict.decision);
```

<!-- output: agent_check -->
```text
decision: allow
```

## Names

A name is lowercase letters, digits and dashes, up to 48 characters, such as `my-bot`. Each check
carries it as `custom:my-bot`, so your agent can never borrow the name, or the rules, of a coding
agent Blackbox already knows.

A name belongs to the first program that uses it. Another program that uses the
same name is not trusted with it ([`agent_not_trusted`](errors/agent_not_trusted.md)); if your own
program moved, the person can re-trust the name with `blackbox forget-agent`.

## When Blackbox is not running

An agent is fail-open by default: its actions run unchecked. To make it fail-closed, pass
`on_unavailable="block"` (`{ onUnavailable: "block" }` in TypeScript) to `bb.agent()`.

## A whole program

The [guarded bot](../../sdk/example_apps/python/guarded_bot.py) ([TypeScript](../../sdk/example_apps/typescript/guarded_bot.ts)) is
this page as a small program you can run: allowed commands run, blocked ones are refused with
the reason, and `--fail-closed` refuses when Blackbox is not running.

## Remember

The guard protects what goes through it. It is a promise your code keeps, not a wall: see
[Verdicts and failures](concepts.md).
