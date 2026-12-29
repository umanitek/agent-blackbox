"""Blackbox's saved settings entry (``plugins.entries.blackbox`` in the main Hermes ``config.yaml``).

:func:`read` is what :func:`..config._blackbox_entry` answers. Read from the machine's MAIN Hermes
config (:func:`..constants.hermes_root`) even while a named profile runs: one set of Blackbox
settings protects every profile, and what the dashboard saves reaches them all.

When the file cannot be read (an installer rewriting it while a dashboard restarts, a parse
error), the entry read last in this process stands in, so a passing read failure never flips
Blackbox's mode — Block stays Block; in a process that has read none, the copy another process kept
(:mod:`.entry_snapshot`). A file that holds nothing, or was just written without the entry, is one a
program is writing: it counts as not readable, never as "no settings". With nothing to stand in the
answer is an :class:`UnreadEntry` (empty), and :func:`known` is False, so a status route says
"starting" instead of presenting the defaults (Audit, nothing blocked) as the person's settings.
WHY (KI-PENDING-b28f8f, VM pass 3, 2026-11-22): a companion app's Overview said "Audit mode … nothing is
blocked yet" while ``blackbox status`` said block, during a dashboard restart.

Pattern: a small **Memento** — the last good read kept for the failures after it.
"""

from __future__ import annotations

import copy
import logging
import os
import time
from pathlib import Path
from typing import Any, Mapping, Optional

from .. import action_context, constants, yaml_files
from ..host_command.hermes_root import home_deleted
from ..upgrade_window import changed_at
from . import entry_snapshot, schema

logger = logging.getLogger(__name__)

#: *of*: the settings file *entry* was read from; it stands in for that file alone.
_last: dict[str, Any] = {"entry": None, "of": None, "problem": "", "reason": ""}
#: The most of a read error kept for health (its first line: the parser names the line there).
_PROBLEM_CHARS = 200
#: How long after its last change a file without Blackbox's entry, which had one before, may still be being written.
BEING_WRITTEN_SECONDS = 5.0


#: What :attr:`UnreadEntry.reason` says, in plain words (never the file's content: a parser's message quotes
#: the line it stopped at, and a settings file can hold a key).
UNREADABLE_PERMISSION = "the config file could not be read: permission denied"
UNREADABLE_IO = "the config file could not be read"
UNREADABLE_PARSE = "the config file could not be parsed: it is not valid YAML settings"
UNREADABLE_LIBRARY = yaml_files.NO_LIBRARY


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
    return UNREADABLE_LIBRARY if isinstance(error, yaml_files.NoYamlLibrary) else UNREADABLE_PARSE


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
        entry = yaml_files.blackbox_entry(yaml_files.load_for_edit(path))
        return None if _unfinished(path, entry) else entry
    except yaml_files.UnreadableYaml as exc:
        logger.debug("blackbox: %s", exc)
        _failed(exc)
        return None


def _last_good() -> Optional[dict[str, Any]]:
    """The settings of the main config file as read last: here, else by any process; None when never."""
    here = _last["entry"] if _last["of"] == _main_config() else None
    return here or entry_snapshot.last_kept(_main_config()) or here


def _lost(config: Mapping[str, Any]) -> bool:
    """Whether *config*, the main config file as parsed, names Blackbox nowhere: neither its settings nor, in
    ``plugins.enabled``, the plugin. Blackbox's own switch-off leaves its settings, and a person who resets them leaves the
    plugin, so this is another program's doing (a file made anew from defaults)."""
    plugins = config.get("plugins")
    enabled = plugins.get("enabled") if isinstance(plugins, Mapping) else None
    return not yaml_files.blackbox_entry(config) and not (isinstance(enabled, list) and "blackbox" in enabled)


#: What :func:`put_back_lost` did with settings another program lost.
SETTINGS_BACK, SETTINGS_GONE = "back", "gone"


def put_back_lost(path: Path, config: dict[str, Any]) -> str:
    """Put the settings kept last back into *config* (read from *path* to be changed and written) when another program lost
    them: :data:`SETTINGS_BACK`; :data:`SETTINGS_GONE` when no copy was kept; "" when none are missing. Every writer that puts
    Blackbox back into the main config, or a setting into it, calls this first: it would make the loss final."""
    main = _main_config()
    if os.path.realpath(path) != os.path.realpath(main) or not _lost(config):
        return ""
    kept = entry_snapshot.kept(main)
    if not kept:
        return SETTINGS_GONE if kept is None else ""
    node = config
    for key in yaml_files.BLACKBOX_ENTRY_PATH[:-1]:
        if not isinstance(node.get(key), dict):
            node[key] = {}
        node = node[key]
    node[yaml_files.BLACKBOX_ENTRY_PATH[-1]] = kept
    return SETTINGS_BACK


def _main_config() -> Path:
    return constants.hermes_root() / "config.yaml"


def _unfinished(path: Path, entry: dict[str, Any]) -> bool:
    """Whether *entry*, read from *path*, is no answer: the file holds nothing, or was just written without the entry it
    had, or lost it (:func:`_lost`) while the settings from before are known. WHY (2026-12-28): empty YAML is valid, so Hermes answers its defaults for it, and a hook that judged in the 0.6 s
    a program took to rewrite the file let a protected file be read. Costs one ``stat`` when there is an entry."""
    try:
        now = path.stat()
        if entry and now.st_size:
            return False
        config = yaml_files.load_for_edit(path)
    except yaml_files.UnreadableYaml as exc:
        if unreadable_reason(exc) == UNREADABLE_PERMISSION:
            return False   # closed to this process: what it was given instead stands
        _failed(exc)
        return True
    except FileNotFoundError:
        now, config = None, {}
    except OSError:
        return False
    if not entry and _lost(config) and _last_good():
        _failed("the config file does not hold Blackbox's settings any more; the last ones stay in force until they are back")
        return True
    if now is None:
        return False   # no file: nothing is being written in it
    if time.time() - changed_at(now) < BEING_WRITTEN_SECONDS and _last_good():
        _failed("the config file was just changed and Blackbox's settings are not in it")
        return True
    return False


def _read_now() -> Optional[dict[str, Any]]:
    """The entry as saved now, or None when that can not be told (why: :func:`problem`)."""
    root = constants.hermes_root()
    if root != constants.hermes_home():
        return _file_entry(root / "config.yaml")
    config_path = root / "config.yaml"
    kept = entry_snapshot.read(config_path)   # a hook's own process: Hermes's merge, without its import (L8)
    if kept is not None:
        return None if _unfinished(config_path, kept) else kept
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
    if _unfinished(config_path, entry):
        return None
    entry_snapshot.keep(key, config_path, entry)
    return entry


def read() -> dict[str, Any]:
    """The saved Blackbox entry; the last good one when it cannot be read now; an
    :class:`UnreadEntry` when it never could be in this process."""
    _last["problem"] = ""   # set again by this read when it fails, even when Hermes hands back the last good copy
    entry = _read_now()
    if entry is None:
        last = _last_good()
        return dict(last) if last is not None else UnreadEntry(_last["reason"])
    _last["entry"], _last["of"] = dict(entry), _main_config()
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


def could_not_tell(entry: Mapping[str, Any]) -> bool:
    """True when *entry* stands for settings that are there, could not be read and were never read before: what the person
    protected is not known, so an action is refused. Not where the file is closed to this process on purpose (an agent's
    sandbox): :func:`mode_when_unset` answers there."""
    return isinstance(entry, UnreadEntry) and entry.reason not in ("", UNREADABLE_PERMISSION)


def mode_when_unset(entry: Mapping[str, Any]) -> str:
    """The mode when *entry* names none: Audit; Block for a hook that judges alone where the settings file is closed to it (an
    agent's sandbox) and no copy of them was kept: it can not know the person's mode, so it takes the protective one (LES-159)."""
    closed = isinstance(entry, UnreadEntry) and entry.reason == UNREADABLE_PERMISSION
    return (schema.Mode.BLOCK if closed and action_context.judged_here() else schema.Mode.AUDIT).value


def forget() -> None:
    """Tests: no read has happened in this process."""
    _last.update(entry=None, of=None, problem="", reason="")
