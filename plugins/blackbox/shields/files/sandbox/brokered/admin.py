"""``admin``: one command a sandboxed agent wants to run as an administrator (its ``sudo``; sandbox permission
``admin-commands``; DEC-257).

The system's own password dialog is the question: it shows the WHOLE command, and only the person's password lets it
run — Blackbox never answers it, so the permission is asked or blocked, never allowed for good. Each request is its
own dialog and its own run: no password, grant or sudo timestamp is kept between two (each run is a new process).

* Only ``sudo <command>`` is served: sudo's own options (``-u`` another user, ``-s``/``-i`` a shell, ``-E`` the
  environment …) are refused, as are control or hidden characters (they would hide part of the command in the
  dialog) and a command too long to show whole (:data:`MAX_COMMAND_CHARS`).
* The hooks have judged the agent's command line before it reached the sandbox (``root-writes``, the never-list):
  this go-between adds the person's own yes, never a way round those.
* The run is a job (the dialog waits for the person); the audit row names the program and the exit code, never the
  command line (an argument may be a token).
* Running a command as an administrator is the platform's (``platform.run_as_admin(argv, prompt, folder) -> (code, output)``, run in "/" on every OS (K3: never a folder
  the agent can write; *folder* is the asker's, for the platform's checks only), which the dialog says,
  macOS: AppleScript ``do shell script … with administrator privileges``; Linux: ``pkexec``). A machine whose
  platform has none yet answers 501, saying so (LES-160).

**Security cost:** the command runs as root, outside the sandbox, for the whole machine.

Usage::

    API_WRITES["admin"](context, {"argv": ["launchctl", "kickstart", "-k", "system/com.example"], "cwd": "/…"})
"""

from __future__ import annotations

import math
import os
import shlex
import threading
import time
from typing import Any, Callable, Mapping, Optional

from ..... import audit
from .....kernel import admin_programs
from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import show_hidden
from ....shield_api import ShieldApiError, ShieldContext
from .. import permissions, platform
from ..permissions import Mode
from .asking import Asking, Planned, decide

PERMISSION = "admin-commands"
MAX_ARGS = 64
#: The most characters the command may take in the dialog, so it is always shown whole.
MAX_COMMAND_CHARS = 600
NOT_HERE = "Running a command as an administrator for an agent is not supported on this machine yet; run it yourself."
#: The platform's runner (None while this machine's platform has none).
run_as_admin: Optional[Callable[[list[str], str, str], tuple[int, str]]] = getattr(platform, "run_as_admin", None)
#: ``(exit code, output) -> bool``: whether the person cancelled the system's dialog (each OS's own signal: osascript's
#: -128, pkexec's dismissed dialog); an OS without one never says so.
dialog_cancelled: Callable[[int, str], bool] = getattr(platform, "admin_dialog_cancelled", lambda code, output: False)
#: ``(argv, prompt, folder) -> refusal``: the platform's own checks of the command (a file the agent can change, a word
#: relative to no folder …), run BEFORE anyone is asked (security review K4); "" = none. An OS without one has none.
platform_refusal: Callable[[list[str], str, str], str] = getattr(platform, "admin_refusal", lambda argv, prompt, folder: "")
#: What the person is told about where the command line is written (Linux: pkexec logs it, security review C7).
LOG_NOTE: str = getattr(platform, "ADMIN_LOG_NOTE", "")
#: Programs never run as an administrator for an agent, and the rule that finds them behind a pass-through program: ONE
#: kernel list every layer reads (security review C4b/c, K2; LES-137).
NOT_RUN_AS_ADMIN = admin_programs.NOT_RUN_AS_ADMIN
#: What Blackbox can not check in a command it runs (said in its question, C4: refuse rather than pin).
RESIDUAL = ("a program that reads the files it is given (make -C, pip install with a path, a build script) runs what "
            "they say, as an administrator")
#: Where every OS runs the command (security review K3), said in the dialog and in Blackbox's question.
RUNS_IN = "/"
WHERE = f"in {RUNS_IN}: a file in the agent's folder must be given by its full path"
#: How long the asking stops for an agent session after the person cancelled the system's dialog (C3).
COOL_SECONDS = 60 * 60
_lock = threading.Lock()
#: How long a claimed run may wait for its job to start before the claim lapses (a planned run never started must not
#: hold the session's one-at-a-time mark for good; security re-review M). The job starts as soon as the door answers.
START_SECONDS = 60.0
#: session -> when its run was claimed; ``math.inf`` once its job started (held until it ends).
_running: dict[str, float] = {}
_cooled: dict[str, float] = {}


def parse(argv: Any) -> str:
    """The command line *argv* (sudo's arguments) runs, as the person reads it; raises ShieldApiError(400) otherwise."""
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGS or not all(isinstance(word, str) and word for word in argv):
        raise ShieldApiError(400, "Blackbox runs one command as an administrator: sudo <command>")
    if argv[0].startswith("-"):
        raise ShieldApiError(400, "Blackbox runs sudo <command> only, without sudo's own options (another user, a shell, "
                                  "the environment)")
    if refused := admin_programs.refused_program(argv):
        raise ShieldApiError(400, f"Blackbox does not run {refused} as an administrator for an agent, as the program or "
                                  "behind nice, nohup, timeout, xargs and the like: it runs whatever comes next")
    if any("  " in word for word in argv):
        raise ShieldApiError(400, "an argument holds a run of spaces the dialog may shorten; Blackbox does not run it")
    line = shlex.join(argv)
    if any(ord(char) < 32 or ord(char) == 127 for char in line) or show_hidden(line, limit=len(line)) != line:
        raise ShieldApiError(400, "the command holds characters the dialog would not show; Blackbox does not run it")
    if len(line) > MAX_COMMAND_CHARS:
        raise ShieldApiError(400, f"the command is longer than {MAX_COMMAND_CHARS} characters, too long to show you whole")
    return line


def prompt(who: str, line: str, folder: str = "") -> str:
    """What the system's password dialog says: who asks, the whole command, and that it runs in "/" (*folder*, the
    asker's, is not where it runs: kept for the callers' signature)."""
    return (f"Blackbox: {who} wants to run this as an administrator, once, in {RUNS_IN}: {line} — a file in the agent's "
            "folder must be given by its full path. Type your password only if you want it.")


def question(line: str, folder: str) -> str:
    """What Blackbox's own question shows the person before any dialog (C2): the whole command, where it runs, what
    Blackbox can not check in it, and where the system writes it."""
    note = f" Note: {LOG_NOTE}." if LOG_NOTE else ""
    return f"sudo {line} — runs {WHERE}. Blackbox can not check what {RESIDUAL}.{note}"


def run(context: ShieldContext, body: Mapping[str, Any]) -> Planned:
    """The ``admin`` endpoint's door (see the module doc): raises when refused, else the planned run.

    Blackbox asks first (security review C2: its own question names the agent and shows the whole command, the folder
    and what it can not check; the system's password dialog is the second factor); each allow is for one run. One
    administrator command runs at a time per agent session (C3: 409 meanwhile), and after the person cancels the
    system's dialog that session is not asked again for :data:`COOL_SECONDS` (403)."""
    line = parse(body.get("argv"))
    asked = Asking.of(context, body)
    settings, permission = permissions.current(), permissions.BY_ID[PERMISSION]
    mode = settings.mode(permission, asked.agent, asked.folder) if asked.agent else settings.strictest_mode(permission, asked.folder)
    if mode is not Mode.ASK or not permission.controllable:
        raise ShieldApiError(403, f"{permission.name} is blocked for this AI agent in Blackbox's sandbox permissions; "
                                  "run it yourself.")
    runner = run_as_admin
    if runner is None:
        raise ShieldApiError(501, NOT_HERE)
    session = asked.instance or asked.agent or f"pid:{asked.pid}"
    argv = list(body["argv"])
    # Every OS runs the command in "/" (K3: never a folder the agent can write); the dialog and the question say so, so a
    # relative path means what the person reads. The asker's folder goes to the platform for its checks only.
    text = prompt(product_name(asked.agent) if asked.agent else "An AI agent", line, asked.folder)
    if refusal := platform_refusal(argv, text, asked.folder):   # K4: before the question, never after the person's yes
        raise ShieldApiError(403, f"Blackbox does not run this as an administrator: {refusal}")
    _admitted(session)
    # K5 / re-review M: the one-at-a-time check and its mark in one step, BEFORE the decision, so a busy session is
    # refused before its once grant is spent; a refused or still-asked request gives its mark back.
    claim(session)
    try:
        decide(PERMISSION, asked, question(line, asked.folder), show_whole=True)
    except BaseException:
        release(session)
        raise

    def work() -> tuple[int, str]:
        with _lock:
            _running[session] = math.inf   # started: held until it ends, never lapsed
        try:
            code, output = runner(argv, text, asked.folder)
        finally:
            release(session)
        if dialog_cancelled(code, output):
            with _lock:
                _cooled[session] = time.time()
        audit.record_for(audit.SANDBOX_RECORDER, event="brokered_admin", workspace=asked.folder,
                         detail={"program": os.path.basename(argv[0]), "agent": asked.agent, "exit": code})
        return code, output
    # The job keeps the program's name only (C7: the command line may hold a token; the dialog showed it whole).
    return Planned("admin", f"sudo {os.path.basename(argv[0])}", asked, work)


def claim(session: str) -> None:
    """Marks *session*'s command as running, or raises 409 when one already runs: the check and the mark in one step
    under one lock (security review K5: two requests decided at the same moment can not both pass)."""
    with _lock:
        if _busy(session):
            raise ShieldApiError(409, "Blackbox runs one administrator command at a time for an agent; wait for the "
                                      "one running to end.")
        _running[session] = time.time()


def release(session: str) -> None:
    """*session*'s command ended."""
    with _lock:
        _running.pop(session, None)


def _busy(session: str) -> bool:
    """Whether *session* holds a run now (call under the lock): started, or claimed less than START_SECONDS ago."""
    claimed = _running.get(session)
    if claimed is not None and claimed < time.time() - START_SECONDS:
        _running.pop(session, None)
        return False
    return claimed is not None


def _admitted(session: str) -> None:
    """Raises unless *session* may be asked now: not while one of its commands runs (409), not while it is cooled after
    a cancelled dialog (403). A check before the question; :func:`claim` decides after it."""
    with _lock:
        if _busy(session):
            raise ShieldApiError(409, "Blackbox runs one administrator command at a time for an agent; wait for the "
                                      "one running to end.")
        if time.time() - _cooled.get(session, 0.0) < COOL_SECONDS:
            raise ShieldApiError(403, "You cancelled the last administrator command for this agent; Blackbox does not ask "
                                      "again in this session. Run it yourself if you meant to.")


def reset() -> None:
    """Tests: forget the running commands and the cooled sessions."""
    with _lock:
        _running.clear()
        _cooled.clear()


__all__ = [
    "COOL_SECONDS",
    "MAX_COMMAND_CHARS",
    "NOT_HERE",
    "NOT_RUN_AS_ADMIN",
    "PERMISSION",
    "RESIDUAL",
    "claim",
    "parse",
    "prompt",
    "question",
    "release",
    "reset",
    "run",
]
