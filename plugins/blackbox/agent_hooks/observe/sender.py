"""Whether a hook event reaching the dashboard was sent by Blackbox's hook runner, run by that agent (DEC-144).

WHY: ``POST /api/agent-hooks/event`` is guarded only by the dashboard's token, and ``/api/session``
hands that token to any local program. Whatever an event says was believed: a program could make
an agent read "connected", mark a session sandboxed, or write an allowed and completed call that
never ran (scorecard M-A7, gap G2.2; LES-142). A secret in the runner would not help — the runner
is a file any program of the person's can read. What the kernel records — which process holds the
connection, what it runs, who its parents are — a program does not choose. So an event counts only when:

1. the process the runner says it is (``runner_pid``) holds the very TCP connection the event came
   in on (the sender's port and the dashboard's port, as the dashboard saw them);
2. that process runs the installed runner (``$BLACKBOX_HOME/agent-hooks/runner.py``);
3. its parent is the process the event names (``pid``, the hook's parent); and
4. one of those parents is the agent the event names (:func:`.agent_of`), and that agent's real
   program — its executable, or the script a runtime such as node runs — is THAT agent's own install
   (``kernel.agent_hosts.is_agents_program``: its native install or npm package, or a system or
   Homebrew file named as its program; never another system program such as /bin/bash).

Anything else is answered (the verdict stays fail-open) but not recorded as the agent's activity. Where only the last part
of 4 fails (a copy Blackbox did not record: an editor extension's), the event is recorded, and refused in Block, as an
agent's outside the sandbox, never as the proven agent's (``protect.unverified.unplaced``, BB-057).
What this does NOT stop: a process the real agent started (a tool call's shell) can run the installed
runner with a payload of its own, and that event is the agent's — the hook judges such a call before it
runs, and the event can only describe that same session.

Read through psutil, which asks each OS's kernel the same questions (macOS libproc, Linux
``/proc``, Windows' process and TCP tables): no OS code here. A question it cannot answer — psutil
missing, a process gone or not readable — is "not proven", the protective branch (LES-159).

Usage (through the observer's entry, which adds condition 4)::

    from . import observe
    observe.sent_by_runner(Sender(sender_port=51234, dashboard_port=9700), runner_pid, parent_pid, "claude-code")
"""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from typing import Any, Optional

from ...kernel import constants
from ...kernel.agent_hosts import runner_record
from . import platform

#: The installed runner every hook command names (``agent_hooks.install_runner`` copies it there).
RUNNER = ("agent-hooks", "runner.py")


@dataclass(frozen=True)
class Sender:
    """The TCP connection an event came in on, as the dashboard saw it (its ASGI ``client`` and
    ``server`` ports). A port of 0 (not known) never proves anything."""

    sender_port: int
    dashboard_port: int


def runner_path() -> str:
    """The installed runner's real path."""
    return os.path.realpath(constants.blackbox_home().joinpath(*RUNNER))


def runner_chain(sender: Sender, runner_pid: int, parent_pid: int, limit: int) -> Optional[list[tuple[int, int, float, str, str]]]:
    """Conditions 1-3 of the module doc: when they hold, *runner_pid* and its parents (at most
    *limit*) as ``(pid, ppid, started, command, real executable)``, for the observer to find the agent in
    (``observe.sent_by_runner``, condition 4). None when any does not hold or can not be read."""
    return checked_chain(sender, runner_pid, parent_pid, limit)[0]


def why_not_runner(sender: Sender, runner_pid: int, parent_pid: int) -> str:
    """Why conditions 1-3 do not hold, in plain words with the facts behind it; "" when they do (BB-074: a
    refusal that names its cause, so a fresh install's difference is found from one re-run)."""
    return checked_chain(sender, runner_pid, parent_pid, 1)[1]


def checked_chain(sender: Sender, runner_pid: int, parent_pid: int, limit: int) -> tuple[Optional[list[tuple[int, int, float, str, str]]], str]:
    """:func:`runner_chain`'s answer and, when it is None, why (:func:`why_not_runner`)."""
    if sender.sender_port <= 0 or sender.dashboard_port <= 0 or runner_pid <= 1 or parent_pid <= 1:
        return None, f"the event named no usable process or connection (runner {runner_pid}, parent {parent_pid})"
    try:
        import psutil
    except ImportError:
        return None, "psutil is not installed: no process can be proven"
    try:
        runner = psutil.Process(runner_pid)
        if not _holds(runner, sender):
            return None, f"process {runner_pid} does not hold the event's connection (port {sender.sender_port})"
        if runner.ppid() != parent_pid:
            return None, f"process {runner_pid}'s parent is {runner.ppid()}, not the {parent_pid} the event names"
        problem = runner_problem(runner.cmdline(), runner.exe(), believed_interpreters())
        if problem:
            return None, problem
    except (psutil.Error, OSError) as error:
        return None, f"process {runner_pid} could not be read ({type(error).__name__})"
    return _chain(psutil, runner, limit), ""


def _holds(runner: Any, sender: Sender) -> bool:
    """*runner* holds the connection from *sender*'s port to the dashboard's port: the platform's
    one-connection lookup first (``platform.holds_connection``; on Linux one kernel lookup, BB-058),
    psutil when it could not tell. WHY: psutil reads the WHOLE TCP table per hook event on Linux,
    about 6 ms per 1,000 connections (124-138 ms at 22,000, measured on a Linux bench)."""
    told = platform.holds_connection(runner.pid, sender.sender_port, sender.dashboard_port)
    if told is not None:
        return told
    return any(conn.laddr and conn.raddr and conn.laddr.port == sender.sender_port
               and conn.raddr.port == sender.dashboard_port for conn in runner.net_connections(kind="tcp"))


#: Interpreter flags that take no value and change nothing the runner does; anything else before the
#: script (``-c``, ``-m``, ``-X opt``, ``-W arg``) means the runner is not the script being run.
_PLAIN_FLAGS = frozenset({"-I", "-E", "-s", "-S", "-B", "-u", "-O", "-OO", "-q", "-P"})


def believed_interpreters() -> frozenset[str]:
    """The base interpreters the hook launcher was written with (``kernel.agent_hosts.runner_record``, in
    Blackbox's home, a self-protection place): the only programs believed to run the runner. Empty = none."""
    return frozenset(runner_record.interpreters())


def _runs_the_runner(argv: list[str], exe: str, believed: frozenset[str], hashes: Optional[dict[str, str]] = None) -> bool:
    """True when the process runs the installed runner as the launcher starts it (:func:`runner_problem` is "")."""
    return not runner_problem(argv, exe, believed, hashes)


def runner_problem(argv: list[str], exe: str, believed: frozenset[str], hashes: Optional[dict[str, str]] = None) -> str:
    """Why the process is NOT one of the *believed* interpreters running the installed runner AS ITS SCRIPT
    ("" when it is), as the hook launcher starts it: ``<interpreter> -I -S [plain flags] <runner.py> …``, where
    ``argv[0]`` is the believed interpreter's path EXACTLY and *exe* — the KERNEL's record of the
    program (``Process.exe()``), which a process can not choose — is that same file.

    WHY (security findings, LOOP-002 cycle 51 and the reviews of FIX-0935, proven with real processes):
    naming the runner's path anywhere was enough (``python3 -c '<forged event>' runner.py``); argv can
    be chosen (``exec -a python3 /bin/cat runner.py``); ANY program named python was believed (a
    one-line C binary run as ``python3 -I runner.py``); and a virtual environment's interpreter — whose
    kernel record is its base interpreter — ran its ``.pth`` files under ``-I`` and can take its
    standard library from ``pyvenv.cfg``. Run as the believed base interpreter's own path with ``-S``,
    Python looks for no environment and runs no ``.pth`` (measured on macOS: argv[0] decides it).
    The binary must still hash as recorded, and its install folder is guarded and read-only
    (``kernel.agent_hosts.runner_record``: an agent that edited its ``encodings`` or ``lib`` was believed).
    What this can NOT see (a residual, same user): a library injected into the real interpreter
    (``LD_PRELOAD``, ``DYLD_INSERT_LIBRARIES``)."""
    if not argv or argv[0] not in believed:
        return f"argv[0] {argv[0] if argv else '(none)'} is not a recorded interpreter ({', '.join(sorted(believed)) or 'none recorded'})"
    if not exe or os.path.realpath(exe) != os.path.realpath(argv[0]):
        return f"the kernel's program {exe or '(unreadable)'} is not argv[0] {argv[0]}"
    if not runner_record.matches(argv[0], runner_record.recorded_hashes() if hashes is None else hashes):
        return f"{argv[0]} no longer hashes as recorded"   # its install folder is guarded; this catches the rest
    rest, flags = list(argv[1:]), set()
    while rest and rest[0] in _PLAIN_FLAGS:
        flags.add(rest.pop(0))
    script = rest[0] if rest else ""
    if not {"-I", "-S"} <= flags:
        return f"not started with -I -S ({' '.join(argv[1:3])})"
    if not script.replace("\\", "/").endswith("/".join(RUNNER)) or os.path.realpath(script) != runner_path():
        return f"its script {script or '(none)'} is not the installed runner {runner_path()}"
    return ""


def _chain(psutil: Any, runner: Any, limit: int) -> list[tuple[int, int, float, str, str]]:
    """*runner* and its parents, at most *limit*; a parent that cannot be read (another user's,
    gone) ends the chain there."""
    chain: list[tuple[int, int, float, str, str]] = []
    current = runner
    for _ in range(limit):
        try:
            chain.append((current.pid, current.ppid(), current.create_time(), shlex.join(current.cmdline())[:4000], current.exe()))
            current = current.parent()
        except (psutil.Error, OSError):
            break
        if current is None:
            break
    return chain
