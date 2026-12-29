# Security notes

Blackbox is a security product, and the programs that talk to it may include the very agents it
watches. These notes say what the SDK and the engine guarantee, and what your program must do.
They describe the SDK as it ships with Blackbox.

## What Blackbox guarantees

- **This machine only.** The engine listens on 127.0.0.1 and nowhere else. The client refuses
  any other address and any proxy.
- **The engine proves itself first.** Before an owner client sends anything secret, the engine
  must answer a fresh challenge signed for the engine recorded on this machine. A program that
  took Blackbox's port never sees your credential, and the key itself never crosses the
  connection: only a value derived from it does.
- **The engine decides who is asking.** On every request it decides whether the caller is the
  person's own program (owner), code an agent runs (agent), or another local program. A name a
  caller gives about itself does not count.
  - The owner key from a process Blackbox cannot place (none found, or its parents can not be read) counts as no
    credential at all ([`not_authorized`](errors/not_authorized.md)), and Blackbox records a HIGH finding: it could
    not tell that program from one an agent started.
  - Code an agent starts and detaches (a double fork, `nohup`, a system launcher) still counts as that agent when it
    runs inside the agent's sandbox (Linux) or under the agent's app (macOS), and the owner key used from it is
    recorded as a HIGH finding. A line of parents too deep to read to its top counts as unread.
  - Two cases this can not tell, so the sandbox is the real boundary for them: on Linux, an agent running WITHOUT
    Blackbox's sandbox that starts a program and detaches it (nothing is left that ties the program to the agent);
    on macOS, a program the system's launcher or Terminal starts for an agent that was itself started from a
    terminal (the app the system holds responsible is the terminal, not the agent). Run agents in Blackbox's
    sandbox, where these programs stay the agent's.
  - A program of the same user outside the sandbox can change the event log itself (`events/log.jsonl`, and the
    events waiting in `events/waiting/`, in Blackbox's home folder): it can hold events back, delete them or add
    false ones, and Blackbox does not notice. Only an event Blackbox itself fails to write is counted and logged.
    Inside the sandbox, the log is out of reach.
  - While the dashboard is not running, each sandboxed agent's hook events that could not be recorded wait in
    `~/.cache/blackbox/hook-spool/` until the dashboard is back and records them. They hold the agent's tool calls
    with their arguments; a prompt's text is never written there. That folder is shared, so in that window other
    sandboxed agents of the same person can read them. The folder is also writable inside the sandbox, so sandboxed
    agents can change or delete those events: a changed one is judged again when it is replayed; a deleted refusal
    is reported on Linux, where the system journal holds its mark, but on macOS and Windows, which have no such
    journal, it is lost unnoticed.
  - Another local program, with no owner key and not an agent's, may only ask whether Blackbox is running, read the
    threat graph's status and ask for a check ([`scope_refused`](errors/scope_refused.md) for the rest).
- **Agents cannot loosen their own rules.** Code an agent runs may check, ask and read about
  itself. It can never change Blackbox ([`agent_cannot_change`](errors/agent_cannot_change.md)).
- **The dashboard's read-only view changes nothing.** A view that shows the dashboard to people who
  are not the person reads a few screens, with no folder, command or other private detail in them,
  and is refused every change ([`read_only_view`](errors/read_only_view.md)). Its key is derived
  from the owner key one way, so it can never act as the owner's; presented from an agent's
  process it counts as that agent.
- **Lowering protection waits for the person.** Such a change is held until the person says
  yes, and an approval covers that exact change only. No program can approve its own change.
- **The person's words are guarded.** The conversation around a finding is read only by the
  person's own programs, only when the person allows it, never cached, and every read is
  audited before it is answered ([Conversation text](settings.md#conversation-text)).
- **No telemetry.** The SDK sends nothing anywhere but to Blackbox on this machine. Blackbox itself
  sends no usage data either, but its installer and its DKG node contact outside services to do their work. None is sent
  prompts, commands, files, findings or anything your program passes to the SDK:
  - npm's registry (`registry.npmjs.org`), when Blackbox is installed or updated, to download the
    node's software. The node itself contacts it only if the person turned the node's updates on:
    Blackbox switches them off. It sees the machine's IP address.
  - Three public services for the Base blockchain (`mainnet.base.org`, `base-rpc.publicnode.com`,
    `base.drpc.org`), to check the threat graph against its record on chain. They see the machine's IP
    address, which public records the node asks about, and the node's own blockchain address.

## What `check()` is, and is not

`check()` protects a program that asks first and then obeys the answer. It is cooperative, not
a wall. What stops an agent is Blackbox's own hooks and sandbox, which work whether or not anyone
calls the SDK. Do not build a security boundary on `check()`
([Verdicts and failures](concepts.md#a-check-is-a-promise-not-a-wall)).

## Where an agent's own time limit is shorter than Blackbox's

An agent that stops waiting for a hook goes on without the answer. Blackbox tells every agent to
wait 10 seconds, and does not accept a wait shorter than 9 seconds: on a busy machine the hook
can need its whole 6.5 second budget plus the time Python takes to start and exit. A shorter wait
in an agent's settings is reported and put back.

Where an agent documents a cap of its own below that, Blackbox writes the cap and can not do more:

- **Codex** holds its `SessionEnd` hook to 3 seconds. Nothing is stopped at a session's end; on a
  busy machine the end of the session may be recorded late or not at all.

- **Windsurf**'s hooks have no time-limit setting, so Blackbox can not write one; how long Windsurf
  waits is Windsurf's own.

On every other agent, every hook that can stop an action (before a tool runs, a prompt, a tool's
output) has the full wait.

## What agents may not read

An agent can not read what Blackbox recorded about agents (the findings and activity logs, the event log, each
agent's records) or its local rule map. It asks the engine instead: `hermes blackbox status` for the counts, and
`hermes blackbox lookup <value>` for one package, domain or address at a time, which the engine limits for an agent
(exit 0 not listed, 1 listed, 3 could not tell, 4 too many lookups for now).

One case follows from that. A sandboxed agent's hook asks the engine first. Only when the engine does not answer does
the hook judge the call itself, and inside the sandbox it can not read the rule map, so it judges without the threat
graph's rules. The local checks still run (Blackbox's own files, protected paths, startup places, keys). The agent can
not cause this from inside the sandbox: it can not stop or signal the engine.

## How the key file is kept from agents

The owner credential is a file in Blackbox's home, readable only by the person's own user
(`dashboard-change.key`, with the read-only view's key and Blackbox's other key files beside it).
An agent runs as that same user, so the file's mode alone does not keep it from an agent. Two
layers do:

- **The hooks refuse a read by pattern.** A tool call, shell command or piece of code that names
  one of Blackbox's key files, by its path or by its name built in pieces in a script, is refused
  in every mode, Audit included. A whole-folder read of a folder that holds one (an archive, a
  recursive search) is refused too. This is a reading of the call's text: a script that makes the
  name some other way at run time can still get past it.
- **Only the agent sandbox stops the read outright.** For an agent Blackbox runs in its sandbox,
  the operating system denies every read of these files, whatever the code does. An agent that
  runs with hooks only, and no sandbox, is held back by the hooks alone.

So connect agents through the sandbox wherever you can. A credential bound to signed code, which
an agent's own code could not present even after reading the file, is planned for after 1.10.0.

## What your program must do

- **Keep the credential to yourself.** The client holds it in memory and never prints it. Do not
  pass Blackbox's key file, or anything read from it, to another program, a child process's
  environment, a log or an error report.
- **Do not run owner code inside an agent.** A program an agent can steer should connect with
  `connect(as_agent=True)`. Then it holds no secret at all.
- **Keep what you read to a minimum.** Findings and timelines describe what a person and their
  agents did. Store only what your feature needs, for as long as it needs it, and let the person
  delete it. Never send conversation text to another service.
- **Show held changes honestly.** When a change comes back held, tell your user it is waiting for
  their yes. Never word a request to make the person approve something they did not mean to.
- **Choose your fail mode on purpose.** Fail-open (the default) keeps work going when Blackbox is
  down. A program that must never act without Blackbox's verdict passes `on_unavailable="block"`. This does
  not cover a threat graph that does not answer: see [Concepts](concepts.md#when-blackbox-cannot-judge).

## Reporting a security problem

Please report security problems privately, as the repository's [security policy](../../../../SECURITY.md) explains, and not
in a public issue.
