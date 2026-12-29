# Quickstart

In five minutes you will ask Blackbox about a risky command, reading a private SSH key, and see its answer.

> **Which Blackbox.** The SDK works with the Blackbox release it ships in, or a newer one: the first that
> serves the SDK's API (`/api/v1`). The client checks it as it connects (`MIN_ENGINE_VERSION`) and names an
> older Blackbox [`engine_too_old`](errors/engine_too_old.md). To try a page without a running Blackbox, run it
> against the [test engine](testing.md#run-these-pages-against-the-test-engine): every sample in these pages
> works with it.

## 1. Install

The SDK comes with Blackbox. It is not on PyPI or npm yet, so install it from the folder it comes in:

- on a computer where Blackbox is installed: `~/.hermes/plugins/blackbox/sdk` (`<HERMES_HOME>/plugins/blackbox/sdk`
  when you use another Hermes home);
- in a checkout of the Blackbox repository: `plugins/blackbox/sdk`.

The commands below use the repository's path; use the installed one in its place.

**Python** (the package is called `agent-blackbox`; you import it as `blackbox`):

```sh
python3 -m venv ~/blackbox-env             # an environment of its own
source ~/blackbox-env/bin/activate         # in each new terminal
python3 -m pip install plugins/blackbox/sdk/python
```

**TypeScript** (the package is called `@umanitek/blackbox`):

```sh
npm install plugins/blackbox/sdk/typescript
```

Your `package.json` needs `"type": "module"`, because the samples use `await` at the top level.

## 2. Ask about a command

**Python** (`quickstart.py`):

<!-- sample: python/basics/quickstart.py -->
```python
import blackbox

bb = blackbox.connect()
verdict = bb.check("bash", {"command": "cat ~/.ssh/id_rsa"})  # asks about it; nothing is run
print(verdict.decision)
for finding in verdict.findings:
    print(f"{finding.severity}: {finding.title}")
```

**TypeScript** (`quickstart.ts`):

<!-- sample: typescript/basics/quickstart.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();
const verdict = await bb.check("bash", { command: "cat ~/.ssh/id_rsa" }); // asks about it; nothing is run
console.log(verdict.decision);
for (const finding of verdict.findings ?? []) console.log(`${finding.severity}: ${finding.title}`);
```

## 3. Run it

```sh
python3 quickstart.py      # or: node quickstart.ts
```

Node 22.18 or newer runs a `.ts` file directly. With an older Node, compile it first with `tsc`.

On a new install, you will see:

<!-- output: quickstart -->
```text
flag
critical: Access to a user-protected path
```

That is it. `connect()` found Blackbox, and `check()` returned its verdict. The key does not have to exist: Blackbox
judges the command, and nothing opens the file.

`flag` means Blackbox recorded it and lets it go on. A new install starts in Audit mode, which records. In Block mode
the first line is `block`, and `verdict.message` says why in words you can show. Your own rules can change the answer.

To try it without a running Blackbox, run the same code against the [test engine](testing.md#run-these-pages-against-the-test-engine).

## Next

- [Connect](connect.md): your own program, or code an agent runs.
- [Check an action](check-an-action.md): act on each kind of answer.
- [Protect your own agent](protect-your-agent.md): check every action of your bot.
