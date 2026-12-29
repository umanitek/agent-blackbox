"""The mark the hook launcher leaves when it finds no Python: the time, in the hook spool (``protect.spool.folder``).

WHY there (BB-307): the launcher runs inside the agent's sandbox, which closes Blackbox's data folder and leaves the
spool writable. So an agent can write or delete a mark too: :func:`take` reads nothing from it but a time.

Usage::

    shell_lines()     # what the launcher script runs before it lets the agent go on
    take(now)         # when it was left (a Unix time), and the mark cleared; None without one
"""

from __future__ import annotations

import shlex
from datetime import UTC, datetime
from pathlib import Path
from typing import Optional

from ...kernel import constants
from ..protect import spool

MARK = "no-python"
TIME = "%Y-%m-%dT%H:%M:%SZ"


def _own_mark() -> Path:
    """The mark in Blackbox's data folder: where the launcher falls back to, and an older one wrote."""
    return constants.blackbox_home() / "agent-hooks" / MARK


def shell_lines() -> str:
    """The launcher's lines that leave the mark, quietly. ``set -C`` (never write over a file or through a link): an agent
    could put a link in the mark's place, and an agent outside the sandbox would then empty what it points at."""
    folder, own, when = shlex.quote(str(spool.folder())), shlex.quote(str(_own_mark())), f"date -u +{TIME}"
    mark = shlex.quote(str(spool.folder() / MARK))
    return f"set -C\n{{ mkdir -p -m 700 {folder}; [ -e {mark} ] || {when} > {mark} || {when} > {own}; }} 2>/dev/null\n"


def take(now: float) -> Optional[float]:
    """When the launcher last left its mark (*now* when it holds no time of the past), the mark cleared; None without one."""
    notes = [spool.take_note(MARK)]
    try:
        notes.append(_own_mark().read_text(encoding="utf-8-sig").strip()[:64])
        _own_mark().unlink()
    except (OSError, ValueError):
        pass   # none there: the usual case
    times = [_moment(note, now) for note in notes if note is not None]
    return max(times) if times else None


def _moment(note: str, now: float) -> float:
    try:
        return min(now, datetime.strptime(note, TIME).replace(tzinfo=UTC).timestamp())
    except ValueError:
        return now


__all__ = ["MARK", "TIME", "shell_lines", "take"]
