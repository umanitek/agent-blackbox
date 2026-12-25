# See your agents

`bb.agents` tells your program which AI agents are on this machine, whether Blackbox protects
each one, and what their sessions are doing. These are the person's own programs' calls.

## Agents, sessions and coverage

<!-- sample: python/guides/agents_overview.py -->
```python
import blackbox

bb = blackbox.connect()

for agent in bb.agents.list().items:
    print(f"{agent.name}: {'protected' if agent.protected else 'not protected'}")
for session in bb.agents.sessions.list().items:
    print(f"running now: {session.agent} in {session.project}")
for row in bb.agents.coverage().items:
    print(f"{row.name} hooks: {row.state}")
```

<!-- sample: typescript/guides/agents_overview.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

for (const agent of (await bb.agents.list()).items) {
  console.log(`${agent.name}: ${agent.protected ? "protected" : "not protected"}`);
}
for (const session of (await bb.agents.sessions.list()).items) {
  console.log(`running now: ${session.agent} in ${session.project}`);
}
for (const row of (await bb.agents.coverage()).items) console.log(`${row.name} hooks: ${row.state}`);
```

<!-- output: agents_overview -->
```text
Claude Code: protected
running now: claude-code in demo
Claude Code hooks: hooked
```

- An **agent** is a kind of AI agent installed here, such as Claude Code.
- An **instance** is one session of it, or a sub-agent that session started.
- **Coverage** says whether Blackbox's hooks are in that agent's settings, so it can see what
  the agent does.

## Everything you can ask

| Python | TypeScript | What it does |
|---|---|---|
| `bb.agents.list()` | `bb.agents.list()` | the agents here, and whether each is protected |
| `bb.agents.sessions.list()` | `bb.agents.sessions.list()` | sessions running now; `state="ended"` (`{ state: "ended" }`) for past ones |
| `bb.agents.sessions.get(id)` | `bb.agents.sessions.get(id)` | one session |
| `bb.agents.sessions.actions(id)` | `bb.agents.sessions.actions(id)` | a session's timeline, a page at a time |
| `bb.agents.coverage()` | `bb.agents.coverage()` | whether Blackbox's hooks are in each agent |
| `bb.agents.set_hooks(agent, on=True)` | `bb.agents.setHooks(agent, { on })` | install a coding agent's hooks, or remove them (removing waits for the person) |
| `bb.agents.map()` | `bb.agents.map()` | what Blackbox protects in each coding agent: each OS, launch mode and layer, and whether it was tested |
| `bb.agents.profiles()` | `bb.agents.profiles()` | each agent's settings folders, and what keeps the hooks from running there |
| `bb.agents.process(pid)` | `bb.agents.process(pid)` | which session a process belongs to: `exists` (it is running now) and `owned` (an agent's session owns the pid) apart |
| `bb.agents.protect(id, on=True)` | `bb.agents.protect(id, { on })` | protect an agent, or stop (stopping waits for the person) |
| `bb.agents.rescan()` | `bb.agents.rescan()` | look for agents again |
| `bb.agents.forget(id)` | `bb.agents.forget(id)` | re-trust one of your own agents (`custom:<name>`), held for the person |
| `bb.agents.sessions.kept_prompts(id, entries)` | `bb.agents.sessions.keptPrompts(id, entries)` | several kept prompts of one session in one read (up to 500), under the same setting |
| `bb.agents.sessions.prompt_text()` | `bb.agents.sessions.promptText()` | whether prompt text is kept, since when, and how many entries still hold some |
| `bb.agents.sessions.kept_prompt(id, entry)` | `bb.agents.sessions.keptPrompt(id, entry)` | a prompt the person chose to keep, under the [conversation-text setting](settings.md#conversation-text) |

A timeline never holds a prompt's text. Only `kept_prompt` reads one, only from the person's own
program, only when the person allows it, and every read is audited first.

For the past sessions, `instances()` also takes `agent`, `project`, `since`, `until` and
`outcome` to narrow the list, and `kind`: `session` (the default), `sub-agent`, or `all` for each
session followed by its sub-agents. For the live view, pass `wait` with the page's cursor to wait up to
25 seconds for the next change. Every argument is in the [reference](reference/agents.md).

## Code an agent runs

The agent client (`connect(as_agent=True)`) has three of these calls on `bb.agents`: `instances()`, `instance(id)`
and `actions(id)`. Blackbox answers them only about the agent's own session and the sub-agents it started. Every
other call on this page is for the person's own programs, and the agent client does not have it.
