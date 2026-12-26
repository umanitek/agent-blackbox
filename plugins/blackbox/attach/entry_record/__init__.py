"""What the entry watch keeps on disk: the agents Blackbox's entry was put into, and the losses not yet said.

Two files under ``$BLACKBOX_HOME`` (:data:`FILES`), changed under one cross-process lock, for the dashboard, a Hermes
session's own sweep and ``blackbox attach`` all write them. An agent is known by its key, ``<kind>:<folder>`` as
``attach.declined`` spells it. A missing or unreadable file reads as empty: the watch then takes what it finds as it is
and never guesses that something was removed. Undo: delete both files. Apart from the watch (``attach.entry_watch``),
which reads the settings through the modules that write this record.

Usage::

    from . import entry_record as record

    record.attached("hermes:/home/me/.hermes")      # Blackbox's entry is in there: watched from now on
    record.forget({"hermes:/home/me/.hermes"})      # the person switched it off: not watched
    record.leave(loss)                              # a loss to be said by whoever records findings
    record.say_each(tell)                           # each one waiting, once told, is forgotten
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, Callable

from ...kernel import constants
from ...kernel.bounded_files import file_lock, read_json_object, write_json_object

ATTACHED_FILE, UNSAID_FILE = FILES = ("attach-entries.json", "attach-entry-losses.json")
#: The most losses kept while nothing records them; past it the oldest go.
MAX_UNSAID = 200
#: How long a change waits for another process's; then it goes on without the lock (a stuck process never stops the sweep).
LOCK_WAIT_SECONDS = 2.0


def _path(name: str) -> Path:
    return constants.blackbox_home() / name


def _list(name: str, field: str) -> list[Any]:
    kept = (read_json_object(_path(name)) or {}).get(field)
    return kept if isinstance(kept, list) else []


def _locked() -> AbstractContextManager[Any]:
    constants.blackbox_home().mkdir(parents=True, exist_ok=True)
    return file_lock(_path(ATTACHED_FILE + ".lock"), timeout_s=LOCK_WAIT_SECONDS)


def known() -> set[str]:
    """The agents Blackbox's entry was put into and not switched off since."""
    return {str(key) for key in _list(ATTACHED_FILE, "attached")}


def _save(keys: set[str]) -> None:
    write_json_object(_path(ATTACHED_FILE), {"attached": sorted(keys)}, what="the agents Blackbox is in")


def attached(key: str) -> None:
    """Watch *key* from now on."""
    if key in known():
        return
    with _locked():
        _save(known() | {key})


def forget(keys: set[str]) -> None:
    """Watch none of *keys* (one agent's spellings) any more."""
    if not keys & known():
        return
    with _locked():
        _save(known() - keys)


def leave(loss: dict[str, str]) -> None:
    """Keep *loss* until :func:`say_each` told it."""
    with _locked():
        waiting = [*_list(UNSAID_FILE, "losses"), loss][-MAX_UNSAID:]
        write_json_object(_path(UNSAID_FILE), {"losses": waiting}, what="an agent's lost Blackbox entry")


def say_each(tell: Callable[[dict[str, str]], None]) -> None:
    """Hand each waiting loss to *tell*, then forget them. One *tell* raises on stays, with those after it."""
    if not _list(UNSAID_FILE, "losses"):
        return
    with _locked():
        waiting = [loss for loss in _list(UNSAID_FILE, "losses") if isinstance(loss, dict)]
        told = 0
        try:
            for loss in waiting:
                tell(loss)
                told += 1
        finally:
            write_json_object(_path(UNSAID_FILE), {"losses": waiting[told:]}, what="an agent's lost Blackbox entry")
