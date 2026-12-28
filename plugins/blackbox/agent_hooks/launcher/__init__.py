"""The hook launcher (``agent-hooks/python``): the small shell script every coding agent's hook names instead of a Python.

WHY: hooks named ``sys.executable`` — Hermes's VERSIONED environment, which an update can prune, leaving every hook on a
missing Python (E2E 2026-11-21). The launcher runs the runner with a Python that exists, and lets the agent go on
(fail-open) when none does.

Usage::

    launcher.write()              # the script, written where it differs; its path
    launcher.python_now()         # the first Python it would try now, "" = none
    launcher.python_that_runs()   # the first that really runs the hook (starts it), "" = none
    launcher.believed_pythons()   # the base interpreters the sender check believes
"""

from __future__ import annotations

import glob
import logging
import os
import shlex
import subprocess
import sys
from pathlib import Path

from ...kernel import constants, engine_link, upgrade_window
from ...kernel.agent_hosts import runner_record
from ...kernel.bounded_files import atomic_write, narrow_mode
from .. import judge_python
from . import mark

logger = logging.getLogger(__name__)

NAME = "python"
RUNNER_FILE = "runner.py"
#: How long one Python may take to run the runner on nothing (a loaded machine: a start took up to 5 s).
START_SECONDS = 10.0
#: The two ends of the launcher's own list of Pythons, by which :func:`python_now` reads it back.
_NAMED, _NEWEST = "for py in ", " $(ls"


def path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / NAME


def write() -> Path:
    """Write the launcher in Blackbox's data folder; its path.

    The runner's local judgement reads config through the plugin's YAML library, so the launcher tries first the
    interpreters of the Pythons proven to import it (:func:`pythons`), always ``-I -S`` (no environment variable, ``.pth``
    or ``pyvenv.cfg`` runs code in it), then the newest Hermes environment, and lets the agent go on (exit 0) when none
    runs it — leaving a mark that becomes a HIGH finding (:mod:`.unchecked`, FIX-0561). While the installer holds its lock
    a tool call is refused instead (``kernel.upgrade_window``).

    WHY a child that says it began, and not ``exec``: a Python can be there and not start (an update cut short: a missing
    library or standard library, an empty file). ``exec`` ended the script on it, unsaid, before a good one named after it.
    An exit code can not tell (measured: a half-removed Python ends 1 as a crashed hook does, an empty file 0), so the
    runner says it began (``upgrade_window.say_begun``) before it reads the call; one that did not begin has read nothing, and
    the next Python gets the whole call. A call whose first Python runs still starts one Python.

    WHY the runner's own text is asked before the next Python: after a rollback an older runner, which never says it
    began, can stand beside this launcher. It has read the call and answered, and a second Python on an empty call would
    put "allowed" over its refusal."""
    target = path()
    hermes_envs = shlex.quote(str(constants.hermes_root())) + "/installs/*/environments/*/venv/bin/python3"
    lock = shlex.quote(str(constants.blackbox_home() / upgrade_window.LOCK_NAME))
    first = " ".join(shlex.quote(python) for python in pythons())
    text = (
        "#!/bin/sh\n"
        "# Blackbox: the Python that runs coding agents' hooks. Rewritten by Blackbox; safe to delete.\n"
        "exec 4>&1\n"
        f"{_NAMED}{first}{_NEWEST} -t {hermes_envs} 2>/dev/null); do\n"
        '    [ -f "$py" ] && [ -x "$py" ] || continue\n'
        f'    begun=$({upgrade_window.BEGUN}=3 "$py" -I -S "$@" 3>&1 >&4 4>&-); code=$?\n'
        '    [ -n "$begun" ] && exit "$code"\n'
        f'    [ -f "$1" ] && ! grep -q {upgrade_window.say_begun.__name__} "$1" && exit "$code"   # an older runner: never says it\n'
        "done\n"
        f'[ "$3" = pre_tool ] && [ -n "$(find {lock} -prune -mmin -{int(upgrade_window.LOCK_COUNTS_SECONDS // 60)} 2>/dev/null)" ] && {{\n'
        f"    echo {shlex.quote(upgrade_window.BEING_UPDATED)} >&2; exit 2; }}   # the Pythons themselves are being replaced\n"
        f"{mark.shell_lines()}"
        "exit 0   # no Python left: the agent goes on (fail-open), and the next hook watch says so\n"
    )
    if not target.exists() or target.read_text(encoding="utf-8-sig") != text:
        atomic_write(target, text, mode=runner_record.LAUNCHER_MODE)   # by rename: a shell running the old one reads it to its end
    narrow_mode(target, runner_record.LAUNCHER_MODE)
    return target


def current() -> Path:
    """:func:`write`; when it can not be written (a full disk, a folder's mode), the launcher already there, which still
    runs the hooks (BB-336: the error ended the hook watch's look before a removed hook was seen). Raises without one."""
    try:
        return write()
    except OSError:
        if not path().is_file():
            raise
        logger.warning("blackbox: the hook launcher could not be brought up to date; the one there stays", exc_info=True)
        return path()


def pythons() -> list[str]:
    """The launcher's first interpreters: the base ones the sender check believes (:func:`believed_pythons`),
    then the stable links as given (LES-179: an engine update keeps the hooks running, unproven, until a rewrite)."""
    stable = [engine_link.stable(python) for python in judge_python.judgement_pythons() or [sys.executable]]
    return list(dict.fromkeys([*believed_pythons(), *stable]))


def believed_pythons() -> list[str]:
    """The base interpreters the hook sender check believes (FIX-0935 review); while none can run, the recorded ones.
    WHY (BB-326): a look during such a gap wrote the launcher and the record without them, and once they were back no hook
    was believed. The launcher passes over one that can not run, and its kept hash refuses one swapped meanwhile. Not one
    with an environment beside it or a link in its place: its bytes can be right and its library another's."""
    there = judge_python.resolved(judge_python.judgement_pythons() or [sys.executable])
    return there or [python for python in runner_record.interpreters()
                     if not os.path.islink(python) and not judge_python.in_an_environment(python)]


def python_now() -> str:
    """The first Python the launcher ON DISK would try now ("" = none, or no launcher that names any)."""
    return next(iter(_named_now()), "")


def python_that_runs() -> str:
    """The first of them that runs the hook runner ("" = none): each is STARTED, so ask only after a hook found none."""
    runner = str(path().with_name(RUNNER_FILE))   # with no event to judge it imports what a hook needs, and ends 0
    return next((python for python in _named_now() if _runs(python, runner)), "")


def _runs(python: str, runner: str) -> bool:
    try:
        done = subprocess.run([python, "-I", "-S", "-B", runner], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=START_SECONDS, check=False, env={**os.environ, upgrade_window.BEGUN: ""})
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def _named_now() -> list[str]:
    """The Pythons the launcher on disk names that are there and executable, in its order.

    WHY its text and not :func:`pythons`: the agents run the script as it was last written, and this process may know
    a Python that script does not name."""
    try:
        line = next(line for line in path().read_text(encoding="utf-8-sig").splitlines() if line.startswith(_NAMED))
        named = shlex.split(line[len(_NAMED):].split(_NEWEST, 1)[0])
    except (OSError, ValueError, StopIteration):
        return []
    envs = sorted(glob.glob(str(constants.hermes_root() / "installs/*/environments/*/venv/bin/python3")))
    return [python for python in [*named, *envs] if os.path.isfile(python) and os.access(python, os.X_OK)]


__all__ = ["NAME", "believed_pythons", "current", "path", "python_now", "python_that_runs", "pythons", "write"]
