# Protect your own agent

If you build your own agent or bot, `bb.agent(name)` puts its actions through the same checks
every protected coding agent gets. You choose a name, and every check carries it.

## First, register the name

Blackbox trusts a name only after your own program has registered it. Until then, every check your
bot makes under that name is refused, even for a harmless command: the verdict is `block`, with the
reason `agent_not_trusted`.

There is no separate call for it. The first check made under the name with the **owner's** client,
`blackbox.connect()` without `as_agent`, registers it:

```python
blackbox.connect().agent("my-bot").check("bash", {"command": "ls"})
```

A name is registered for one program: the Python or Node that runs, the script file it was given, and
every other argument that is an existing file. So this check must be made by your bot's **own file**. From any other file, it would register that
file, and your bot would stay refused. The sample below does it when you start it with `--register`.

Save the sample as `bot.py` (or `bot.ts`), then, in your own terminal:

```sh
python bot.py --register      # once; prints: registered      (or: node bot.ts --register)
python bot.py                 # from now on                   (or: node bot.ts)
```

- Do it yourself, not through a coding agent: an agent can not register a name.
- Start the bot the same way both times, with the same Python or Node and the same file. `python -c` and
  `python -m` name no file, so they can not register or use a name.
- If you start the bot with a file as an argument, register it with that same argument:
  `python bot.py config.json --register`, then `python bot.py config.json`. Registered without it, the bot is
  refused as another program when you add it. Or pass the file as `--config=config.json`: an argument that starts
  with a dash is not part of the registration. Keep the `=`: in `--config config.json` the file is an argument again.
- To change the files of a name that is already registered, free the name first with `blackbox forget-agent`, then
  register it again.
- On Windows the owner's client is not supported yet ([Connect](connect.md)), so a name can not be
  registered there.
- The [test engine](testing.md) does not ask for this step.

## Guard a function

Wrap the functions that act (run a command, send a request, move money). Blackbox checks each
call before it runs.

<!-- sample: python/guides/agent_guard.py -->
```python
import sys

import blackbox
from blackbox import errors

if "--register" in sys.argv:   # once, from your own terminal
    first = blackbox.connect().agent("my-bot").check("bash", {"command": "ls"})
    print("registered" if first.checked else f"not registered: {first.reason}")
    sys.exit()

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

if (process.argv.includes("--register")) { // once, from your own terminal
  const owner = await blackbox.connect();
  const first = await owner.agent("my-bot").check("bash", { command: "ls" });
  console.log(first.checked ? "registered" : `not registered: ${first.reason}`);
  process.exit();
}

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

Put this in the same file as the guard above. In a file of its own it is another program, so it needs
another name, registered the same way.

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

A name belongs to the program that [registered it](#first-register-the-name). Another program that uses the
same name is not trusted with it ([`agent_not_trusted`](errors/agent_not_trusted.md)); if your own
program moved, the person can free the name with `blackbox forget-agent`, and you register it again.

## When Blackbox is not running

An agent is fail-open by default: its actions run unchecked. To make it fail-closed, pass
`on_unavailable="block"` (`{ onUnavailable: "block" }` in TypeScript) to `bb.agent()`.

## A whole program

The [guarded bot](../../sdk/example_apps/python/guarded_bot.py) ([TypeScript](../../sdk/example_apps/typescript/guarded_bot.ts)) is
this page as a small program you can run: allowed commands run, blocked ones are refused with
the reason, and `--fail-closed` refuses when Blackbox is not running. Its name is `demo-bot`: start it
once with `--register` first, as above.

## Remember

The guard protects what goes through it. It is a promise your code keeps, not a wall: see
[Verdicts and failures](concepts.md).
