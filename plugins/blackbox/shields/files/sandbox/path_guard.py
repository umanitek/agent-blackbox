"""Blackbox's PATH block in the person's shell startup files: put there, kept there, and every putting-back recorded.

The block (``kernel.shell_path``) puts the agent launchers first on PATH, so an agent started from a terminal starts
inside the sandbox. :func:`keep_on_path` writes it at each sandbox sync and, once Blackbox had put it there before
(:func:`marker`), records a restoration when it was gone or changed (:func:`restorations`, read by File Shield's
alerts). This module is the one writer of that record.

While the shell startup files are open to agents (DEC-261 with DEC-265's guard; BB-107), the block is also kept on a
beat (:func:`beat`: the dashboard about every 2 s, and at each agent session start): its damage is MEASURED
(``shell_path.damage``, never a saved state, LES-166), put right, and each putting-back recorded with its severity and
the lines that undid it (secret values redacted). A start file replaced with a link is never followed (G1) and is
reported once for as long as it stays that link. Every line added to a shell start file since the last look is
recorded too (:func:`lines_added`, E2: an installer's or an agent's write from inside the sandbox, which the hooks never
see), high when a line is suspicious (``persistence_places.suspicious_shell_lines``).

Usage::

    keep_on_path(launcher_dir())   # at each sandbox sync
    beat(launcher_dir())           # the guard's beat
    restorations()                 # [{"ts", "files", "kind", "severity", "lines"}], newest first
    lines_added()                  # [{"ts", "file", "lines", "suspicious", "severity"}], newest first
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Optional

from ....kernel import persistence_places, redaction, shell_path
from ....kernel.bounded_files import atomic_write, read_small_text
from .layout import home

#: How many PATH-block restorations, and added-lines records, are kept for File Shield's alerts.
MAX_RESTORATIONS = 20
MAX_LINE_RECORDS = 50
#: The most lines, and characters a line, one record keeps.
MAX_LINES, MAX_LINE_CHARS = 20, 300
#: The most bytes of remembered (redacted) start-file text read back.
MAX_SEEN_BYTES = 4 * 1024 * 1024


def marker() -> Path:
    """Written once Blackbox has put its block on PATH: a block missing AFTER that was removed."""
    return home() / "on-path"


def _restorations_path() -> Path:
    return home() / "path-restored.json"


def keep_on_path(folder: Path) -> None:
    """Puts the block on PATH; when Blackbox had put it there before and it is gone or changed, the
    restoration is recorded for File Shield's alerts (an agent or a program undid it)."""
    on_path = marker()
    # Only a block that is gone or changed is a restoration: lines the person adds around a whole
    # block change nothing (add() leaves the file alone), and Blackbox's own older block is an upgrade.
    was_on, whole, upgrade = on_path.is_file(), shell_path.intact(folder), shell_path.upgradable(folder)
    changed = shell_path.add(folder)
    if changed and was_on and not whole and not upgrade:
        _record_restoration([str(path) for path in changed])
    if not was_on:
        on_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(on_path, "1\n", mode=0o644)


def _record_restoration(files: list[str], kind: str = "changed", severity: str = "high", lines: tuple[str, ...] = ()) -> None:
    row = {"ts": time.time(), "files": files, "kind": kind, "severity": severity, "lines": _shown(lines)}
    atomic_write(_restorations_path(), json.dumps(([row] + restorations())[:MAX_RESTORATIONS]), mode=0o644)


def _shown(lines: Any) -> list[str]:
    """*lines* as a record keeps them: secret values redacted, each and their number bounded."""
    return [redaction.redact_secret_values(str(line))[:MAX_LINE_CHARS] for line in list(lines)[:MAX_LINES]]


def _json(path: Path) -> Any:
    text = read_small_text(str(path), MAX_SEEN_BYTES, nofollow=True)
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def beat(folder: Path, person: Optional[Path] = None) -> None:
    """One beat of the guard (see the module doc), for the launcher *folder* in *person*'s home. Only once Blackbox has
    put its block on PATH (:func:`marker`): before that there is nothing to keep."""
    if not marker().is_file():
        return
    person = person or Path.home()
    _keep(folder, person)
    _look_for_lines(person)


def _keep(folder: Path, person: Path) -> None:
    found = shell_path.damage(folder, person)
    named = {each.path for each in found}
    # every other shell start file that is a link now (.bash_login, fish's config …): never followed, reported HIGH
    found += [shell_path.Damage(path, "link", "high") for path in shell_path.linked_start_files(person) if path not in named]
    links_path = home() / "path-links-seen.json"
    seen_links = _json(links_path) or {}
    # A link or a file that is not a regular one is never acted on: reported once for as long as it stays so.
    links = {str(each.path): _link_target(each.path) for each in found if each.kind in _NOT_ACTED_ON}
    if links != seen_links:
        atomic_write(links_path, json.dumps(links), mode=0o600)
    if not found or shell_path.upgradable(folder, person):
        return
    changed = {str(path) for path in shell_path.add(folder, person)} if any(each.kind not in _NOT_ACTED_ON for each in found) else set()
    for each in found:
        if each.kind in _NOT_ACTED_ON and seen_links.get(str(each.path)) == links[str(each.path)]:
            continue   # reported already, while it stays that link
        if each.kind in _NOT_ACTED_ON or str(each.path) in changed:
            _record_restoration([str(each.path)], each.kind, each.severity, each.lines)


_NOT_ACTED_ON = ("link", "unreadable")


def _link_target(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _start_files(person: Path) -> list[Path]:
    """The shells' own start files in the home as written (``shell_path.shell_start_files``' one list)."""
    root = str(person).rstrip("/")
    return [Path(path) for path in sorted(shell_path.shell_start_files(root)) if path.startswith(root + "/")]


def _look_for_lines(person: Path) -> None:
    """Every line added to a shell start file since the last look, recorded (E2); the first look only remembers."""
    seen_path = home() / "shell-seen.json"
    seen = _json(seen_path)
    first = not isinstance(seen, dict)
    seen = {} if first else seen
    now, rows = {}, []
    for path in _start_files(person):
        text = shell_path.read_start_file(path)
        if text is None:
            continue   # a link or not a regular file: never read through (G1; the guard reports a link)
        kept = redaction.redact_secret_values(shell_path.without_block(text))
        now[str(path)] = kept
        before = seen.get(str(path))
        if first or not isinstance(before, str):
            continue
        old = set(before.splitlines())
        added = [line for line in kept.splitlines() if line.strip() and line not in old]
        if added:
            suspicious = persistence_places.suspicious_shell_lines("\n".join(added))
            rows.append({"ts": time.time(), "file": str(path), "lines": _shown(added), "suspicious": suspicious,
                         "severity": "high" if suspicious else "info"})
    if now != seen:
        atomic_write(seen_path, json.dumps(now), mode=0o600)
    if rows:
        atomic_write(_lines_path(), json.dumps((rows + lines_added())[:MAX_LINE_RECORDS]), mode=0o600)


def _lines_path() -> Path:
    return home() / "shell-lines.json"


def lines_added() -> list[dict[str, Any]]:
    """The lines added to the shell start files, newest first: ``[{"ts", "file", "lines", "suspicious", "severity"}]``."""
    rows = _json(_lines_path())
    return [row for row in rows if isinstance(row, dict) and isinstance(row.get("lines"), list)] if isinstance(rows, list) else []


def restorations() -> list[dict[str, Any]]:
    """The times File Shield put the PATH block back, newest first: ``[{"ts", "files"}]``."""
    try:
        rows = json.loads(_restorations_path().read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    return [row for row in rows if isinstance(row, dict) and isinstance(row.get("files"), list)] if isinstance(rows, list) else []


__all__ = ["MAX_LINE_RECORDS", "MAX_RESTORATIONS", "beat", "keep_on_path", "lines_added", "marker", "restorations"]
