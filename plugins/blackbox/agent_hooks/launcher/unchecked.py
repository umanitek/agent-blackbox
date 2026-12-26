"""The agents' actions went unchecked because the hook launcher found no Python: said once, and never "connected" over it.

A hook that can not run lets the agent go on (fail-open, by design). Two signals, because each misses what the other sees:

* the MARK (:mod:`.mark`): the launcher leaves the time when no Python runs the hook (none there, or none that starts). It is the only trace of a gap while the
  dashboard was not running, or between two looks. WHY in the hook spool (``protect.spool.folder``; BB-307): the launcher
  runs inside the agent's sandbox, which closes Blackbox's data folder, so the mark written there never existed;
* the LOOK (:func:`look`, every hook-watch look): the dashboard itself asks whether the launcher on disk finds a Python.
  WHY: the sandbox leaves the spool writable, so an agent can delete the mark or put something in its place.

The mark is not trusted: an agent can write one, so only its time is read, it never leaves this machine, and it raises at
most one finding in :data:`SAY_AGAIN_SECONDS`.

Usage::

    finding = look(lambda: bool(hooked_agents()))   # the HIGH finding to record, None when there is nothing new to say
    status(last_event, 900)                         # what an agent's status says instead of "connected", "" when nothing
"""

from __future__ import annotations

import math
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Optional

from ...kernel import constants
from ...kernel.bounded_files import KeptJson
from .. import launcher
from . import mark

FINDING_ID = "self-protection:agent-hook-no-python"
PASSED_TITLE = "An AI agent's actions went unchecked: Blackbox's hook found no Python to run"
MISSING_TITLE = "AI agents are not checked: Blackbox's hook finds no Python to run"
HEALED_TITLE = "AI agents may have gone unchecked: Blackbox's hook found no Python to run"
#: The least time between two findings about marks. WHY: an agent can write marks, and one finding per look would push
#: the real ones out of the size-capped audit log.
SAY_AGAIN_SECONDS = 60 * 60
_RESUMED = "Checking resumed: the hooks have a Python again."
_STILL = "The hooks still have no Python: reinstall Blackbox, or the app that installed it."


def _state_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "unchecked.json"


_kept = KeptJson(_state_path, "when the agents' actions went unchecked")


def _state() -> dict[str, Any]:
    return _kept.read()


def _number(value: Any) -> float:
    """*value* as the time it should be; 0 for anything else a damaged file can hold (a status never fails on it)."""
    return float(value) if isinstance(value, (int, float)) and math.isfinite(value) else 0.0


def look(anyone_hooked: Callable[[], bool]) -> Optional[dict[str, Any]]:
    """One look: the launcher rewritten when it finds no Python, and the HIGH finding when that, or a mark, is news.
    *anyone_hooked*: whether any agent runs Blackbox's hooks (asked only when no Python is found)."""
    now = time.time()
    marked = mark.take(now)
    state = _state()
    missing = launcher.path().is_file() and not launcher.python_now()
    if missing or marked is not None:
        launcher.current()   # rewritten with the Pythons there are now
    # Named and there is not running: after a mark, and until one does, a Python is started to know (never on a quiet look).
    still = not launcher.python_that_runs() if marked is not None or state.get("none") else missing and not launcher.python_now()
    missing = (missing or still) and anyone_hooked()
    if marked is None and not missing and not state.get("missing_said"):
        return None
    passed_said = _number(state.get("passed_said"))
    say_passed = marked is not None and not 0 <= now - passed_said < SAY_AGAIN_SECONDS
    say_missing = missing and not state.get("missing_said")
    last = now if missing else max(marked or 0, _number(state.get("last")))
    _kept.save({"last": last, "none": still and missing, "passed_said": now if say_passed else passed_said,
                "missing_said": bool(still and (missing or state.get("missing_said")))})
    if not say_passed and not say_missing:
        return None
    advice = _STILL if still else _RESUMED
    if say_passed:
        when = datetime.fromtimestamp(marked or now, UTC).strftime(mark.TIME)
        return _finding(PASSED_TITLE, f"at {when}: the hook launcher found no Python and let the agent go on. {advice}", when)
    when = datetime.fromtimestamp(now, UTC).strftime(mark.TIME)
    if still:
        return _finding(MISSING_TITLE, f"The hook launcher finds no Python, so what the agents do is not checked. {advice}", when)
    return _finding(HEALED_TITLE, f"at {when}: the hook launcher named no Python that exists. {advice}", when)


def _finding(title: str, evidence: str, when: str) -> dict[str, Any]:
    return {"identifier": FINDING_ID, "category": "self-protection", "severity": "high", "title": title, "tool_name": "",
            "evidence": evidence[:400], "confirmed": False, "source": "custom", "fields": {"last": when}}


def status(last_event: float, seconds: float) -> str:
    """What an agent's status says when its hook finds no Python now, or found none in the last *seconds* and no action
    has been checked since (*last_event*: its last checked one); "" otherwise."""
    state = _state()
    last = _number(state.get("last"))
    if launcher.path().is_file() and not launcher.python_now() or state.get("none") is True and last_event < last:
        return ("What it does is not checked: Blackbox's hook finds no Python that runs. Reinstall Blackbox, or the app that "
                "installed it.")
    if last_event < last and time.time() - last < seconds:
        return ("Some of what it did may not have been checked: for a while Blackbox's hook found no Python to run. It has one "
                "again; the next checked action shows it.")
    return ""


__all__ = ["FINDING_ID", "HEALED_TITLE", "MISSING_TITLE", "PASSED_TITLE", "SAY_AGAIN_SECONDS", "look", "status"]
