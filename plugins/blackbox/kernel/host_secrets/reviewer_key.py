"""The AI reviewer's TYPED key, in a key file of its own in Blackbox's home (``key_files.REVIEWER``, mode 0600).

A key Hermes already holds is kept as its variable's name (``llm.api_key_env``, KI-371) and never comes here. WHY a
file: a typed key was saved as text in Hermes' ``config.yaml``, which agents need to read, and from there it reached
the settings copy and Hermes' own backups of that file. Every file on ``kernel.key_files``' list is closed to agents
by the hooks and by every sandbox.

Usage::

    reviewer_key.save_apart(updates, persist)   # settings.py: a typed key goes to the file, the rest to the config
    reviewer_key.read()                         # config.py: the key, "" when there is none or it is closed to this process
    reviewer_key.move_out_of_config()           # at the dashboard's start: a key an earlier version left in the config
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable

from .. import constants, key_files, yaml_files
from ..bounded_files import atomic_write, read_small_text

logger = logging.getLogger(__name__)
MAX_KEY_BYTES = 8192


def path() -> Path:
    return constants.blackbox_home() / key_files.REVIEWER


def read() -> str:
    """The typed key, or "" (none, or this process may not read it: the reviewer then runs without one)."""
    return (read_small_text(str(path()), MAX_KEY_BYTES, nofollow=True) or "").strip()


def save_apart(updates: dict[str, Any], persist: Callable[[dict[str, Any]], bool]) -> bool:
    """Save *updates* (validated settings) with *persist*, the typed key apart: it goes to its file first, and any
    copy in the config is removed. A key that was cleared, or is now kept as a variable's name, leaves no file behind
    (one way at a time, KI-371). False when the key or the settings could not be saved; the key never lands in the
    config instead."""
    llm = updates.get("llm")
    if not isinstance(llm, dict) or not {"api_key", "api_key_env"} & set(llm):
        return persist(updates)
    typed = llm.get("api_key")
    try:
        if typed:
            atomic_write(path(), typed + "\n", mode=0o600, durable=True)
        done = persist({**updates, "llm": {**llm, "api_key": None}})   # None: removed from the config
        if done and not typed:
            path().unlink(missing_ok=True)
        return done
    except OSError as exc:
        logger.warning("blackbox: the AI reviewer's key could not be saved (%s)", type(exc).__name__)
        return False


def move_out_of_config() -> bool:
    """Move a key an earlier version saved in ``config.yaml`` to its file; True when one was moved. A ``${NAME}``
    there is a reference, not a key: it stays. Never raises (a start goes on without it)."""
    from .. import settings   # late: settings reads this module
    config_path = constants.hermes_root() / "config.yaml"
    llm = yaml_files.blackbox_entry(yaml_files.load_yaml(config_path)).get("llm")
    key = str(llm.get("api_key") or "").strip() if isinstance(llm, dict) else ""
    if not key or "${" in key:
        return False
    moved = bool(settings.write_settings({"llm": {"api_key": key}}).get("ok"))
    if moved:
        logger.warning("blackbox: the AI reviewer's key was moved out of config.yaml into Blackbox's closed key file")
    else:
        logger.warning("blackbox: the AI reviewer's key could not be moved out of config.yaml; it is tried again at the next start")
    return moved


__all__ = ["move_out_of_config", "path", "read", "save_apart"]
