"""The record of the Hermes sessions known to run without Blackbox: ``agent-hooks/hermes-unguarded.json``.

Written by ``agent_hooks.hermes_load``, the one reader of Hermes's log. Usage::

    record = recorded()
    record.named          # [{"pid": 4242, "started": 1798451092.0, "home": "/home/user/.hermes"}]
    keep(record)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ...kernel import constants
from ...kernel.bounded_files import read_json_object, write_json_object

#: The most sessions without Blackbox kept.
MAX_UNGUARDED = 32


def _unguarded_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "hermes-unguarded.json"


@dataclass
class Record:
    """What the log said of Hermes processes: *named*, each load failure tied to its process; *untied_at*, the time of
    the newest line of an upgrade that could not be tied to one (0.0: none); *install*: the start of the upgrade since
    which the logs were read again for it."""

    named: list[dict[str, Any]]
    untied_at: float = 0.0
    install: float = 0.0


def recorded() -> Record:
    """The record on this machine (an empty one when there is none, or it can not be read)."""
    held = read_json_object(_unguarded_path()) or {}
    rows = held.get("sessions")
    untied, install = (float(at) if isinstance(at, (int, float)) else 0.0 for at in (held.get("untied_at"), held.get("install")))
    return Record([row for row in (rows if isinstance(rows, list) else [])
                    if isinstance(row, dict) and isinstance(row.get("pid"), int) and isinstance(row.get("started"), (int, float))],
                   untied, install)


def keep(record: Record) -> None:
    """Writes *record* (its newest :data:`MAX_UNGUARDED` sessions)."""
    write_json_object(_unguarded_path(), {"sessions": record.named[-MAX_UNGUARDED:], "untied_at": record.untied_at,
                                          "install": record.install}, what="the Hermes sessions without Blackbox")


__all__ = ["MAX_UNGUARDED", "Record", "keep", "recorded"]
