"""What the agent home held of the person's before ``blackbox setup`` wrote anything (FIX-PENDING-8460a7).

The installer's rollback removes what an attempt added to an agent home that existed before it,
judged by the entries it found there when it began. By then the home is never as the person
left it: the Hermes this command runs in (or the caller's earlier Hermes call) has already laid
out its start-up skeleton and default ``SOUL.md``, and ``blackbox setup`` has recorded its engine
link. A rolled-back install therefore kept all of that and still said nothing was left behind.

:func:`person_entries` answers the installer's question from here, before setup writes: the
entries that are the person's. A home holding nothing but an unused start-up skeleton (empty
skeleton folders, log files, the default ``SOUL.md``) holds nothing of theirs, so every entry
counts as this attempt's and a rollback removes it; Hermes lays the skeleton out again on its
next start. Any other home is the person's as it is, every entry kept.

Usage::

    env[BEFORE_ENV] = "\\n".join(person_entries(agent_home()))   # handed to the installer
"""

from __future__ import annotations

import os
from pathlib import Path

#: The environment variable the installer reads the before-list from (one name per line).
BEFORE_ENV = "BLACKBOX_AGENT_HOME_BEFORE"

#: The folders Hermes creates in its home on every start (hermes_cli.config, kept in step by a test).
START_FOLDERS = frozenset({"cron", "sessions", "logs", "memories", "pairing", "hooks", "image_cache",
                           "audio_cache", "skills"})
_LOG_SUFFIX = ".log"


def agent_home() -> Path:
    """The agent home the installer works in: ``$HERMES_HOME``, else ``~/.hermes`` (as the installer)."""
    return Path(os.environ.get("HERMES_HOME") or Path.home() / ".hermes")


def _only_logs(folder: Path) -> bool:
    """Whether *folder* holds nothing but log files and empty folders (Hermes's ``logs/curator``)."""
    for entry in folder.iterdir():
        if entry.is_symlink():
            return False
        if entry.is_dir() and not _only_logs(entry):
            return False
        if entry.is_file() and not entry.name.endswith(_LOG_SUFFIX):
            return False
    return True


def _start_skeleton(entry: Path) -> bool:
    """Whether *entry* is part of Hermes's start-up skeleton, with nothing of the person's in it."""
    if entry.is_symlink():
        return False
    if entry.name == "SOUL.md" and entry.is_file():
        try:
            from hermes_cli.default_soul import DEFAULT_SOUL_MD, is_legacy_template_soul
        except ImportError:   # a Hermes that keeps it elsewhere: could not tell, so it counts as the person's
            return False
        try:
            text = entry.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            return False
        return text == DEFAULT_SOUL_MD or is_legacy_template_soul(text)
    return entry.name in START_FOLDERS and entry.is_dir() and _only_logs(entry)


def person_entries(home: Path) -> list[str]:
    """The names in *home* that are the person's: none for a missing home or one holding only an
    unused start-up skeleton, else every entry (the person's home is never judged entry by entry)."""
    if not home.is_dir():
        return []
    entries = sorted(home.iterdir())
    if all(_start_skeleton(entry) for entry in entries):
        return []
    return [entry.name for entry in entries]


__all__ = ["BEFORE_ENV", "START_FOLDERS", "agent_home", "person_entries"]
