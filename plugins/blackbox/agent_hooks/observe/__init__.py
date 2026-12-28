"""Which coding-agent processes run on this machine right now — whether or not Blackbox has a
hook in them. READ-ONLY: the observer lists and classifies; it never signals or stops a process.

WHY: a hook only reports the instances that run it. An agent started in a way that skips hooks
(Claude Code ``--bare``), from a config home Blackbox has not hooked yet (``CLAUDE_CONFIG_DIR``,
``CODEX_HOME``…), or before its hooks were trusted would otherwise be invisible. The observer
shows it as "running, not protected" and tells :mod:`..profiles` about the config home it uses.

Usage::

    from . import observe
    table = observe.read_table()            # {pid: Proc}
    observe.ancestry(hook_parent_pid)       # {pid: Proc} of that process and its parents only (cheap)
    observe.running(table)                  # [Running] — one per agent process tree root
    observe.agent_of(table, hook_parent_pid)  # the agent process a hook was run by
    observe.acting_event(event)             # whose event it is when another agent reads that hook file
    observe.launch_of(table, agent_pid)     # "headless" / "interactive" / "ide" / "sdk"
    observe.read_users()                    # {pid: (real uid, effective uid)}
    observe.descendants(table, pid)         # every process started (at any depth) by *pid*
    observe.host_pid(sandbox_id, pid)       # a sandboxed hook's pid as the host's (Linux PID namespace)
    observe.sent_by_runner(Sender(port, 9700), runner_pid, pid, agent)   # an event's sender is that agent's runner (DEC-144)
"""

from __future__ import annotations

import re
import shlex
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePath
from typing import Mapping, Optional

from ...kernel.agent_hosts import HOSTS, Host, installs, is_agents_program
from .. import permission_risks
from ..instances.model import Running
from . import platform
from .hook_program import acting_event, hook_program
from .hooks_off import hooks_switched_off
from .launched import launched_by_blackbox
from .sender import Sender, checked_chain
from .skipped import config_home, run_reason

__all__ = ["Origin", "Proc", "Sender", "acting_event", "agent_of", "ancestry", "classify", "descendants", "hook_program", "hooks_switched_off", "host_pid", "launch_of", "origin_of", "program_of", "reached_the_top", "read_table",
           "read_users", "running", "sent_by_runner", "why_not_sent_by_runner"]

_LINE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\w{3} +\w{3} +\d+ +[\d:]+ +\d{4})\s++(.*)$")
#: argv words that say an agent runs without a person at the keyboard, per agent.
_HEADLESS = {"claude-code": ("-p", "--print"), "gemini-cli": ("-p", "--prompt"), "codex": ("exec", "e"),
             "copilot-cli": ("-p", "--prompt"), "cursor": ("-p", "--print"), "opencode": ("run",), "devin": ("-p",),
             # Cline CLI (docs.cline.bot/cli/cli-reference, 2026-11-22): --json is its headless output mode
             # (KI-573: a real `cline -P gemini -m … --json` run was shown "interactive").
             "cline": ("--json",)}
#: The option each agent's command line names its model with (KI-566: Claude Code's and Gemini
#: CLI's hook payloads name none; the command line the person gave does).
_MODEL_OPTIONS = {"claude-code": ("--model",), "gemini-cli": ("-m", "--model"), "codex": ("-m", "--model"),
                  "copilot-cli": ("--model",), "cursor": ("--model",), "opencode": ("-m", "--model"), "cline": ("-m", "--model"),
                  "devin": ("--model",)}
#: Claude Code's helpers that it starts from its own program and leaves idle (2.1.358): Chrome's side of its extension, its
#: background sessions' daemon, terminal and the spare one kept ready. A session one of them takes runs its hooks.
_CLAUDE_HELPERS = ("--chrome-native-host", "--daemon-worker", "--bg-pty-host", "--bg-spare")
_SERVER = {"codex": ("app-server", "mcp-server", "mcp"), "opencode": ("serve",), "claude-code": ("mcp", *_CLAUDE_HELPERS)}
#: The flag of a server an agent starts for its own sessions and leaves running after they end
#: (``background``), and the words that name it. WHY (Linux round L8, BB-LINUX-PENDING-d53bcb):
#: Codex 0.172's TUI starts ``~/.codex/packages/app-server-daemon/…/codex app-server --listen unix://
#: --managed-daemon`` and its ``codex app-server daemon pid-update-loop``; once the TUI exits they
#: belong to init and, sending no hook event while idle, were flagged HIGH "running without
#: Blackbox". Every turn the daemon serves runs Codex's hooks, so idle it is like an open editor: it
#: is named unseen only for a reason its hooks would not run — trust missing, hooks switched off —
#: which is read from Codex's own config, never from these words (a run that names them gains nothing).
_DAEMON_WORDS = {"codex": ("--managed-daemon", "daemon"), "claude-code": _CLAUDE_HELPERS}
#: The first words of the service an agent keeps running for its background sessions, idle between them (BB-423).
_SERVICE = {"claude-code": ["daemon", "run"]}
#: An agent's own setup commands, run as the FIRST word: they install, update or check the agent and
#: never start a session, so no hook event ever comes from them (``maintenance``). WHY (FIX-0613, BB-001, clean
#: VM 2026-11-26): Claude Code's installer runs ``claude install``, which was reported HIGH "running
#: without Blackbox". Like the daemon words, naming one gains a run nothing: a run whose hooks are
#: switched off is still named unseen with its reason (``unguarded._reportable``).
_MAINTENANCE = {"claude-code": ("install", "update", "upgrade", "doctor", "config", "migrate-installer", "setup-token",
                                "--version", "-v", "--help", "-h")}
#: Runtimes that run an agent's script — the script (or ``-m`` module) is then the program. Any
#: spelling a runtime is installed under: ``python3.14``, macOS's framework ``Python``, ``nodejs``.
_RUNTIME = re.compile(r"^(?:node(?:js)?|bun|deno|tsx|pypy3?|[Pp]ython(?:\d+(?:\.\d+)*)?)$")
#: A runtime's options that run inline code (no program), and those that take a value.
_INLINE = frozenset({"-c", "-e", "--eval", "-p", "--print"})
_VALUED = frozenset({"-X", "-W", "-r", "--require", "--import", "--loader", "--env-file", "--config"})
MAX_ANCESTORS, MAX_COMMAND = 12, 4000   #: how many parents a walk goes up; how much of a command line is kept


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    started: float
    command: str


def read_table() -> dict[int, Proc]:
    """Every process on this machine, by pid ({} when the list cannot be read)."""
    table = {}
    for line in platform.process_table().split("\n"):   # never splitlines(): it cuts a command at U+2028 too, a forged row
        match = _LINE.match(line)
        if not match:
            continue
        try:
            started = time.mktime(time.strptime(" ".join(match.group(3).split()), "%a %b %d %H:%M:%S %Y"))
        except ValueError:
            started = 0.0
        table[int(match.group(1))] = Proc(int(match.group(1)), int(match.group(2)), started, match.group(4)[:MAX_COMMAND])
    return table


def host_pid(sandbox_id: str, pid: int) -> int:
    """*pid* as the host sees it: a hook inside Blackbox's sandbox on a Linux kernel below 6.12 runs
    in the sandbox's own PID namespace and reports ITS numbers (``platform.host_pid``)."""
    return platform.host_pid(sandbox_id, pid)


def ancestry(pid: int) -> Optional[dict[int, Proc]]:
    """*pid* and its parents (up to :data:`MAX_ANCESTORS`), by pid — the part of the process list
    :func:`agent_of` and :func:`launch_of` walk, read from the kernel in microseconds instead of
    listing every process. {} when *pid* is gone; None when this system cannot answer that way
    (callers then read the whole list)."""
    chain = platform.process_ancestry(pid, MAX_ANCESTORS)
    if chain is None:
        return None
    return {pid_: Proc(pid_, ppid, started, command[:MAX_COMMAND]) for pid_, ppid, started, command in chain}


def reached_the_top(chain: Optional[Mapping[int, Proc]]) -> bool:
    """Whether *chain* (:func:`ancestry`) is the WHOLE line up: its topmost process is a child of the system's first
    process (pid 1: launchd, init) or is it. WHY: the walk stops at :data:`MAX_ANCESTORS`; a stopped walk has not read
    the parents above it, and 13 nested shells would hide the agent above the 12th (the security review of the owner
    key's downgrade). None, {} and a stopped walk are not read."""
    if not chain:
        return False
    tops = [proc for proc in chain.values() if proc.ppid not in chain]
    return len(tops) == 1 and (tops[0].ppid in (0, 1) or tops[0].pid == 1)


def _words(command: str) -> list[str]:
    try:
        return shlex.split(command)[:40]
    except ValueError:
        return command.split()[:40]


def _argv(proc: Proc) -> list[str]:
    """*proc*'s arguments, each word whole: the kernel's record when it is the SAME command line
    the process list showed (a reused pid answers another one), else the line split as a shell
    would — which loses the quotes ``ps`` never printed."""
    exact = platform.process_argv(proc.pid)
    if exact and " ".join(exact)[:MAX_COMMAND] == proc.command:
        return exact[:40]
    return _words(proc.command)


def _split(words: list[str]) -> tuple[str, list[str]]:
    """``(program, its arguments)`` of a command line: argv[0], or — for a runtime — the script
    it runs (past the runtime's own options) or the module after ``-m``. ``("", [])`` when a
    runtime runs inline code (``-c`` / ``-e``) or nothing."""
    if not words or not _RUNTIME.match(PurePath(words[0]).name):
        return (words[0], words[1:]) if words else ("", [])
    skip = False
    for position, word in enumerate(words[1:], start=1):
        if skip:
            skip = False
        elif word == "-m" and position + 1 < len(words):
            return words[position + 1], words[position + 2:]
        elif word in _INLINE:
            return "", []
        elif word in _VALUED:
            skip = True   # the option's value is not the script
        elif not word.startswith("-"):
            return word, words[position + 1:]
    return "", []


def program_of(proc: Proc) -> tuple[str, list[str]]:
    return _split(_argv(proc))   # the script or module a runtime runs, else argv[0]; and its arguments


@lru_cache(maxsize=2048)
def _real_path(program: str) -> str:
    """*program*'s real file (links followed); "" when it is not a path to a file."""
    if "/" not in program:
        return ""
    try:
        return str(Path(program).resolve())
    except (OSError, RuntimeError):
        return ""


def classify(command: str) -> Optional[Host]:
    """The agent a command line is, judged by its PROGRAM (:func:`_split`: argv[0], or the script
    or module a runtime runs): its file name — as run and as its real file — against each
    agent's ``programs``, and its real path against each agent's ``packages`` (an npm-installed
    agent's ``…/node_modules/@openai/codex/bin/codex.js``), or a version file of its native install (BB-368). Never a substring of the line, so
    ``vim claude.md`` is not Claude Code."""
    program, _args = _split(_words(command))
    if not program:
        return None
    real = _real_path(program)
    names = {PurePath(program).name, PurePath(real).name if real else ""} - {""}
    versioned = installs.version_file_agent(real)
    for host in HOSTS:
        if names & set(host.programs) or host.id == versioned or any(f"/node_modules/{package}/" in real for package in host.packages):
            return host
    return None


def _launch(host: Host, words: list[str]) -> str:
    program, rest = _split(words)
    if rest[:1] and rest[0] in _MAINTENANCE.get(host.id, ()):
        return "maintenance"
    if rest[:2] == _SERVICE.get(host.id):
        return "background"
    if any(word in _SERVER.get(host.id, ()) for word in rest[:2]):
        return "background" if any(word in _DAEMON_WORDS.get(host.id, ()) for word in rest[:3] + rest[-1:]) else "sdk"
    if any(word in _HEADLESS.get(host.id, ()) for word in rest):
        return "headless"
    return "ide" if PurePath(program).name in ("Cursor", "Windsurf") else "interactive"


#: Programs that start another program with its arguments unchanged — Blackbox's own sandbox
#: launcher runs ``sandbox-exec -f <profile> <agent> <its arguments>`` — and their options that
#: take a value.
_WRAPPERS = {"sandbox-exec": frozenset({"-f", "-p", "-n", "-D"})}


def _unwrapped(words: list[str]) -> list[str]:
    """*words* past a wrapper (:data:`_WRAPPERS`) and its options: the program it runs and that
    program's arguments; *words* unchanged when argv[0] is no wrapper."""
    valued = _WRAPPERS.get(PurePath(words[0]).name) if words else None
    if valued is None:
        return words
    position = 1
    while position < len(words) and words[position].startswith("-"):
        position += 2 if words[position] in valued else 1
    return words[position:]


def _model_option(host: Host, words: list[str]) -> str:
    _program, rest = _split(_unwrapped(words))
    options = _MODEL_OPTIONS.get(host.id, ())
    for position, word in enumerate(rest):
        if word in options and position + 1 < len(rest):
            return rest[position + 1][:80]
        if word.startswith("--model="):
            return word.split("=", 1)[1][:80]
    return ""


def model_of(table: Mapping[int, Proc], pid: int) -> str:
    """The model the agent process *pid* was started with (``--model X``, ``-m X``, ``--model=X``),
    "" when its command line names none. A parent that is a wrapper running this same agent
    (Blackbox's sandbox launcher: ``sandbox-exec -f … claude --model haiku``) is read too. WHY
    (KI-575, real run 2026-11-22): under the launcher the agent's own process did not carry the
    words the person typed; its ``sandbox-exec`` parent did."""
    proc = table.get(pid)
    host = classify(proc.command) if proc is not None else None
    if host is None or proc is None:
        return ""
    found = _model_option(host, _words(proc.command))
    parent = table.get(proc.ppid)
    if not found and parent is not None:
        words = _words(parent.command)
        if words and PurePath(words[0]).name in _WRAPPERS and classify(" ".join(shlex.quote(w) for w in _unwrapped(words))) is host:
            found = _model_option(host, words)
    return found


def launch_of(table: Mapping[int, Proc], pid: int) -> str:
    """How the agent process *pid* was started, read from its command line: ``headless``
    (``claude -p``, ``codex exec``, ``gemini -p``, ``opencode run``…), ``sdk`` (``codex
    app-server``, ``opencode serve``), ``background`` (a server it leaves running for its sessions:
    ``codex app-server --managed-daemon``), ``ide`` (the Cursor / Windsurf app) or ``interactive``;
    "" when *pid* is not an agent process in *table*."""
    proc = table.get(pid)
    host = classify(proc.command) if proc is not None else None
    return _launch(host, _words(proc.command)) if host is not None and proc is not None else ""


def _reason(host: Host, proc: Proc) -> str:
    words = _argv(proc)
    return run_reason(host, proc.pid, proc.command, words, _split(words)[1])


def _part_of_another(table: Mapping[int, Proc], proc: Proc, host: Host) -> bool:
    """Whether the same agent's process above *proc* stands for it (:func:`running`). Not an idle helper, for a run with a reason
    of its own (BB-423); a reason one above has too is told there: a terminal's helper repeats its session's words."""
    above, child = [], proc
    while len(above) < MAX_ANCESTORS and (parent := table.get(child.ppid)) is not None and classify(parent.command) is host:
        above.append(child := parent)
    if not above or _launch(host, _argv(above[0])) != "background":
        return bool(above)
    reason = _reason(host, proc)
    return not reason or any(_reason(host, parent) == reason for parent in above)


def running(table: Mapping[int, Proc]) -> list[Running]:
    """One :class:`Running` per agent process whose parent is not the same agent (an agent's own
    helper processes are part of it, not more instances) — or is its idle helper, when this one's own hooks are off."""
    out = []
    for proc in table.values():
        host = classify(proc.command)
        if host is None or _part_of_another(table, proc, host):
            continue
        words = _argv(proc)
        out.append(Running(proc.pid, proc.ppid, host.id, _launch(host, words), config_home(host, proc.pid), _reason(host, proc), proc.started,
                           tuple(permission_risks.from_command(host.id, _split(words)[1])), platform.process_cwd(proc.pid)[:500],
                           launched_by_blackbox(proc.pid)))
    return out


def agent_of(table: Mapping[int, Proc], pid: int, agent: str) -> int:
    """The pid of the *agent* process that *pid* (a hook's parent) belongs to: the nearest
    ancestor (or *pid* itself) that is that agent, climbing on only while the parent is the same
    agent too (an agent's launcher and its program are ONE instance, as in :func:`running`); 0
    when none is (the hook then has no process to follow).

    WHY the climb stops at the first other process: an agent started by another run of the same
    agent (a ``claude -p`` that a Claude Code session runs as a tool) is its OWN instance — the
    outermost one would give two sessions one process (found in the KI-548 process-tree test)."""
    current, top = table.get(pid), 0
    for _ in range(MAX_ANCESTORS):
        if current is None:
            break
        host = classify(current.command)
        if host is not None and host.id == agent:
            top = current.pid
        elif top:
            break   # the chain of this agent's processes ended
        current = table.get(current.ppid)
    return top


@dataclass(frozen=True)
class Origin:
    """*why_not*: why an event was not sent by the agent's own runner, "" when it was. *unplaced_copy*: the runner is
    Blackbox's and a process run as that agent started it, but its program is not the install Blackbox recorded (BB-057):
    that process, as ``(pid, started)`` read from the system; None otherwise."""

    why_not: str = ""
    unplaced_copy: Optional[tuple[int, float]] = None


def sent_by_runner(sender: Sender, runner_pid: int, parent_pid: int, agent: str) -> bool:
    """True when the hook event that came in on *sender*'s connection was sent by the installed
    hook runner, child of *parent_pid*, run by *agent* (DEC-144; :mod:`.sender`)."""
    return not why_not_sent_by_runner(sender, runner_pid, parent_pid, agent)


def why_not_sent_by_runner(sender: Sender, runner_pid: int, parent_pid: int, agent: str) -> str:
    """Why :func:`sent_by_runner` does not hold, with the facts behind it; "" when it does (BB-074)."""
    return origin_of(sender, runner_pid, parent_pid, agent).why_not


def origin_of(sender: Sender, runner_pid: int, parent_pid: int, agent: str) -> Origin:
    """Where a hook event came from (:class:`Origin`)."""
    chain, why = checked_chain(sender, runner_pid, parent_pid, MAX_ANCESTORS)
    if not chain:
        return Origin(why)
    table = {pid: Proc(pid, ppid, started, command) for pid, ppid, started, command, _exe in chain}
    found = agent_of(table, parent_pid, agent)
    if not found:
        # the programs only, never their arguments: a parent's command line can carry a token (review of 66eee235f7)
        return Origin(f"no {agent} among the runner's parents ({'; '.join(PurePath((_words(proc.command) or ['?'])[0]).name for proc in list(table.values())[1:4])})")
    executable = next(exe for pid, *_rest, exe in chain if pid == found)
    script, _args = _split(_words(table[found].command))
    program = script if _RUNTIME.match(PurePath(executable).name) else executable   # node cli.js: the script
    return Origin() if is_agents_program(program, Path.home(), agent) else Origin(f"{agent}'s program {program} is not its own install", (found, table[found].started))


MAX_DESCENDANTS = 2000


def read_users() -> dict[int, tuple[int, int]]:
    """``{pid: (real uid, effective uid)}`` for every process ({} when it cannot be read)."""
    users = {}
    for line in platform.process_users().split("\n"):
        words = line.split()
        if len(words) == 3 and all(word.lstrip("-").isdigit() for word in words):
            users[int(words[0])] = (int(words[1]), int(words[2]))
    return users


def descendants(table: Mapping[int, Proc], pid: int) -> list[Proc]:
    """Every process *pid* started, at any depth (bounded), nearest first; *pid* itself is not in it."""
    children: dict[int, list[Proc]] = {}
    for proc in table.values():
        children.setdefault(proc.ppid, []).append(proc)
    found, queue, seen = [], [pid], {pid}
    while queue and len(found) < MAX_DESCENDANTS:
        for child in children.get(queue.pop(0), []):
            if child.pid not in seen:
                seen.add(child.pid)
                found.append(child)
                queue.append(child.pid)
    return found
