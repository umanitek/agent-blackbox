"""Blackbox's saved settings entry (``plugins.entries.blackbox`` in the main Hermes ``config.yaml``).

:func:`read` is what :func:`..config._blackbox_entry` answers. Read from the machine's MAIN Hermes
config (:func:`..constants.hermes_root`) even while a named profile runs: one set of Blackbox
settings protects every profile, and what the dashboard saves reaches them all.

When the file cannot be read (an installer rewriting it while a dashboard restarts, a parse
error), the entry read last in this process stands in, so a passing read failure never flips
Blackbox's mode — Block stays Block. Before any good read there is nothing to stand in: the
answer is an :class:`UnreadEntry` (empty), and :func:`known` is False, so a status route says
"starting" instead of presenting the defaults (Audit, nothing blocked) as the person's settings.
WHY (KI-PENDING-b28f8f, VM pass 3, 2026-11-22): a companion app's Overview said "Audit mode … nothing is
blocked yet" while ``blackbox status`` said block, during a dashboard restart.

Pattern: a small **Memento** — the last good read kept for the failures after it.
"""

from __future__ import annotations

import copy
import logging
from pathlib import Path
from typing import Any, Mapping, Optional

from .. import action_context, constants, yaml_files
from ..host_command.hermes_root import home_deleted
from . import entry_snapshot, schema

logger = logging.getLogger(__name__)

_last: dict[str, Any] = {"entry": None, "problem": "", "reason": ""}
#: The most of a read error kept for health (its first line: the parser names the line there).
_PROBLEM_CHARS = 200


#: What :attr:`UnreadEntry.reason` says, in plain words (never the file's content: a parser's message quotes
#: the line it stopped at, and a settings file can hold a key).
UNREADABLE_PERMISSION = "the config file could not be read: permission denied"
UNREADABLE_IO = "the config file could not be read"
UNREADABLE_PARSE = "the config file could not be parsed: it is not valid YAML settings"


class UnreadEntry(dict):
    """The empty entry answered when the saved settings could not be read and none were read
    before in this process: defaults stand in, and they are not the person's settings.

    ``reason`` says why in plain words (one of the ``UNREADABLE_*`` texts) once a read was tried
    and failed; "" while none has failed yet (the engine is starting). WHY it is carried here: a caller tells "not
    read yet" (the engine is starting, nothing is wrong) from "read and failed" (the person must
    fix the file) — the second never answers "retry" forever (review of the engine_starting code)."""

    def __init__(self, reason: str = "") -> None:
        super().__init__()
        self.reason = reason


def unreadable_reason(error: object) -> str:
    """The plain ``UNREADABLE_*`` text for a read *error* (or the error it was raised from)."""
    cause = getattr(error, "__cause__", None) or error
    if isinstance(cause, PermissionError):
        return UNREADABLE_PERMISSION
    if isinstance(cause, OSError):
        return UNREADABLE_IO
    return UNREADABLE_PARSE


def _hermes_config() -> Any:
    """Hermes's merged config (config.yaml + managed scope, cached on the files' signature). WHY the
    read-only form (Linux round L7, BB-LINUX-PENDING-88f30f): ``load_config`` deep-copies the WHOLE
    config on every call and this read runs on most dashboard requests and every hook judgement —
    profiled on the busy VM it was about a tenth of the dashboard's CPU. Hermes older than
    ``load_config_readonly`` falls back to ``load_config``. WHY not asked for a home that is not there: Hermes's reader makes
    the home and its folders, so reading Blackbox's settings brought back a ~/.hermes the person had deleted."""
    if home_deleted(constants.hermes_home()):
        from hermes_cli import managed_scope

        return managed_scope.apply_managed_overlay({})   # what the machine's administrator set still holds
    from hermes_cli import config as hermes_config

    reader = getattr(hermes_config, "load_config_readonly", None) or hermes_config.load_config
    return reader()


def _failed(error: object) -> None:
    """Remember why the config could not be read, for health (FIX-0586): the last good settings
    stand in, and the person is told their edit is not applied."""
    _last["problem"] = " ".join(str(error).split())[:_PROBLEM_CHARS] or "unknown error"
    _last["reason"] = unreadable_reason(error)


def _file_entry(path: Path) -> Optional[dict[str, Any]]:
    """The entry read from the file *path* itself, without Hermes; None when it can not be read (why: :func:`problem`)."""
    try:
        return yaml_files.blackbox_entry(yaml_files.load_for_edit(path))
    except yaml_files.UnreadableYaml as exc:
        logger.debug("blackbox: %s", exc)
        _failed(exc)
        return None


def _read_now() -> Optional[dict[str, Any]]:
    """The entry as saved now, or None when the config cannot be read (why: :func:`problem`)."""
    root = constants.hermes_root()
    if root != constants.hermes_home():
        return _file_entry(root / "config.yaml")
    config_path = root / "config.yaml"
    kept = entry_snapshot.read(config_path)   # a hook's own process: Hermes's merge, without its import (L8)
    if kept is not None:
        return kept
    key = entry_snapshot.signature(config_path)
    try:
        cfg = _hermes_config()
    except (ImportError, AttributeError, TypeError) as exc:
        # Hermes's reader is not there, or not as Blackbox knows it: the person's own file is, and it says whether they chose Block.
        logger.debug("blackbox: this Hermes has no config reader Blackbox knows (%s); reading config.yaml directly", exc)
        return _file_entry(config_path)
    except Exception as exc:  # health: allow BLE001 -- an unreadable config is answered below, never raised
        logger.debug("blackbox: config load failed (%s)", exc)
        _failed(exc)
        return None
    # Only Blackbox's own entry is copied: the read-only config is Hermes's cached object.
    entry = copy.deepcopy(yaml_files.blackbox_entry(cfg))
    # Hermes' stand-in for an unreadable file: its last-known-good copy (it holds the entry: the
    # person's settings, read before) or its defaults (no entry: nothing was read).
    if type(cfg).__name__ == "FailedConfigRead":
        _failed(getattr(cfg, "read_error", None) or "")
        return entry or None
    entry_snapshot.keep(key, config_path, entry)
    return entry


def read() -> dict[str, Any]:
    """The saved Blackbox entry; the last good one when it cannot be read now; an
    :class:`UnreadEntry` when it never could be in this process."""
    _last["problem"] = ""   # set again by this read when it fails, even when Hermes hands back the last good copy
    entry = _read_now()
    if entry is None:
        last = _last["entry"]
        return dict(last) if last is not None else UnreadEntry(_last["reason"])
    _last["entry"] = dict(entry)
    return entry


def unread_reason() -> str:
    """Why the saved settings have never been readable in this process, in plain words (an
    ``UNREADABLE_*`` text): "" once they were read, and while no read has failed yet (starting)."""
    entry = read()
    return entry.reason if isinstance(entry, UnreadEntry) else ""


def problem() -> str:
    """Why the saved settings could not be read at the last read ("" when it succeeded): the last
    good settings stand in meanwhile, and health says so (:mod:`..health.config_read`)."""
    return str(_last["problem"])


def known(entry: dict[str, Any]) -> bool:
    """True when *entry* (what :func:`read` answered) holds the person's settings."""
    return not isinstance(entry, UnreadEntry)


def mode_when_unset(entry: Mapping[str, Any]) -> str:
    """The mode when *entry* names none: Audit; Block for a hook that judges alone where the settings file is closed to it (an
    agent's sandbox) and no copy of them was kept: it can not know the person's mode, so it takes the protective one (LES-159)."""
    closed = isinstance(entry, UnreadEntry) and entry.reason == UNREADABLE_PERMISSION
    return (schema.Mode.BLOCK if closed and action_context.judged_here() else schema.Mode.AUDIT).value


def forget() -> None:
    """Tests: no read has happened in this process."""
    _last["entry"], _last["problem"], _last["reason"] = None, "", ""
