"""The agents the operator switched protection OFF for — so no automatic sweep switches it back on.

Blackbox re-attaches every agent it finds, on a timer, as a self-heal: the dashboard's background
rescan (every minute), its manual refresh, and the guard's periodic auto-attach. Without a record of
the operator's choice, unticking an agent in the dashboard's Local agents window (or running
``blackbox detach``) was undone within a minute. This file is that record.

The rule, in one place:

* ``detach_hermes`` / ``detach_openclaw`` ADDS its target BEFORE it takes Blackbox out (the operator said no), and takes
  it off again when the detach fails: a sweep in another process that finds the entry gone finds the choice too;
* a successful ``attach_hermes`` / ``attach_openclaw`` REMOVES it (the operator said yes again —
  the dashboard toggle, or ``blackbox attach``);
* every AUTOMATIC sweep skips listed targets (:func:`is_declined`); an explicit command does not.

Stored as ``$BLACKBOX_HOME/attach_declined.json`` (``{"targets": ["hermes:/path", …]}``), written
atomically. Fail-open: an unreadable file reads as "nothing declined" and is logged — the worst case
is a re-attach, never an agent left unprotected by mistake. It is never written over: a file that can not
be read now stays, and a damaged one is kept beside the new one (``attach_declined.json.damaged``).

Pattern: Global Object (one module-level store; one lock serialises this process's
read-modify-write; a write from another process between our read and write can lose one entry,
which the next detach or attach rewrites).

Usage::

    from . import declined

    @declined.remembers("hermes", switched_off=True)    # a successful detach records the switch-off
    def detach_hermes(home, *, dry_run=False, ...): ...

    if declined.is_declined("openclaw", workspace): ...   # an automatic sweep skips it
"""

from __future__ import annotations

import functools
import json
import logging
import threading
from pathlib import Path
from typing import Any, Callable

from ..kernel import constants
from ..kernel.yaml_files import atomic_write
from . import entry_record as watched
from .report import AttachReport

logger = logging.getLogger(__name__)

#: The file's name under ``$BLACKBOX_HOME``.
FILE_NAME = "attach_declined.json"
_lock = threading.Lock()


def same_path(path: str | Path) -> str:
    """One spelling per folder, so ``~/x``, ``/home/me/x/`` and a symlink to it compare equal."""
    path = Path(str(path)).expanduser()
    try:
        return str(path.resolve())
    except OSError:
        return str(path)


def key(kind: str, target: str | Path) -> str:
    """One spelling per target: the kind, then the folder as :func:`same_path` spells it."""
    return f"{str(kind).lower()}:{same_path(target)}"


def _keys(kind: str, target: str | Path) -> set[str]:
    """Every spelling a record of *target* may be stored under: :func:`key`, and the one records
    were written in before it (``~`` expanded only) — a switch-off recorded then must still hold."""
    return {key(kind, target), f"{str(kind).lower()}:{Path(str(target)).expanduser()}"}


def _path() -> Path:
    return constants.blackbox_home() / FILE_NAME


def _load() -> set[str]:
    """The recorded targets; OSError when the file can not be read, ValueError when it holds no list of them."""
    try:
        data = json.loads(_path().read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return set()
    targets = data.get("targets") if isinstance(data, dict) else None
    if not isinstance(targets, list):
        raise ValueError(f"{FILE_NAME} holds no list of targets")
    return {item for item in targets if isinstance(item, str)}


def _read() -> set[str]:
    try:
        return _load()
    except (OSError, ValueError):
        logger.warning("blackbox.attach: %s could not be read; treating no agent as switched off", FILE_NAME,
                       exc_info=True)
        return set()


def _read_to_change() -> set[str]:
    """The recorded targets, for a write over them: OSError when they can not be read now; a damaged file is set aside."""
    try:
        return _load()
    except ValueError:
        path = _path()
        path.replace(path.with_name(FILE_NAME + ".damaged"))
        logger.warning("blackbox.attach: %s was damaged; it is kept as %s.damaged", FILE_NAME, FILE_NAME)
        return set()


def _write(keys: set[str]) -> None:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({"targets": sorted(keys)}, indent=1) + "\n")


def is_declined(kind: str, target: str | Path) -> bool:
    """Whether the operator switched protection off for this target (automatic sweeps skip it)."""
    with _lock:
        return bool(_keys(kind, target) & _read())


def _change(kind: str, target: str | Path, *, present: bool) -> None:
    """Record (*present*) or forget the operator's switch-off. Logged, never raised, on a write error."""
    spellings = _keys(kind, target)
    with _lock:
        if bool(spellings & _read()) == present:
            return
        try:
            keys = _read_to_change()
            _write(keys | {key(kind, target)} if present else keys - spellings)
        except OSError:
            logger.warning("blackbox.attach: could not save %s", FILE_NAME, exc_info=True)


def remembers(kind: str, *, switched_off: bool) -> Callable[[Callable[..., AttachReport]], Callable[..., AttachReport]]:
    """Decorate an attach (``switched_off=False``) or detach (``switched_off=True``) of one
    target: a real (not ``dry_run``) call whose report says ``ok`` records or forgets the
    operator's switch-off for that target, and has the entry watch leave it alone or watch it.
    The wrapped function's first argument is the target."""
    def wrap(function: Callable[..., AttachReport]) -> Callable[..., AttachReport]:
        @functools.wraps(function)
        def recorded(target: Path, *args: Any, dry_run: bool = False, **kwargs: Any) -> AttachReport:
            if dry_run:
                return function(target, *args, dry_run=dry_run, **kwargs)
            before = is_declined(kind, target)
            if switched_off:
                _change(kind, target, present=True)
            ok = False
            try:
                report = function(target, *args, dry_run=dry_run, **kwargs)
                ok = bool(report.get("ok"))
            finally:
                _change(kind, target, present=switched_off if ok else before)
            if ok and switched_off:
                watched.forget(_keys(kind, target))
            elif ok:
                watched.attached(key(kind, target))
            return report
        return recorded
    return wrap
