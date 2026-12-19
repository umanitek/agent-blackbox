"""An agent saving the person's secrets in its OWN state files: flagged, never refused (FIX-0625, KI-666).

Linux round L1: Codex 0.171 writes its exported environment — API keys included — to
``~/.codex/shell_snapshots/``; Claude Code keeps similar shell snapshots in ``~/.claude/shell-snapshots/``.
The agent writes them itself, not through a tool call, so no hook sees it and the sandbox could only
stop the agent working. Owner decision D-15: WATCH and FLAG first. On the dashboard's observer look
(:func:`catch_up`, every few seconds, a ``stat`` per file) each new or changed file in a known
agent state folder is read once (at most :data:`MAX_FILE_BYTES`) for credential-shaped values: a
recognised provider key (``kernel.redaction.SECRET_VALUE_RULES``) or a long value given to a
secret-named variable (``export OPENAI_API_KEY=…``). One MEDIUM, flag-only finding per agent and
look (a first look finds every snapshot already there: one finding, never a burst) naming the agent,
the newest such file, how many there are and the variable names — never a value. Never shared
(``source: custom``).

Usage::

    state_secrets.catch_up()   # how many findings were recorded
"""

from __future__ import annotations

import glob
import hashlib
import logging
import os
import re
import stat
import threading
from pathlib import Path
from typing import Any, Optional

from ..kernel import constants
from ..kernel.bounded_files import read_json_object, write_json_object
from ..kernel.redaction import SECRET_NAME_RE, SECRET_VALUE_RULES

logger = logging.getLogger(__name__)

#: ``agent id → (product name, files under the home folder that hold its saved shell state)``.
STATE_FILES = {"codex": ("Codex", "~/.codex/shell_snapshots/*"),
               "claude-code": ("Claude Code", "~/.claude/shell-snapshots/*")}
MAX_FILES_PER_AGENT = 64
#: Read from each end of a larger file: a secret near the start or the end is still found (pentest 2026-12-03).
MAX_FILE_BYTES = 512 * 1024
#: Lines are scanned one by one up to this length, which bounds the regex time per file.
MAX_LINE_CHARS = 4096
#: A value given to a secret-named variable counts from this length (shorter ones are flags, ports, booleans).
MIN_NAMED_VALUE_CHARS = 16
_ASSIGNMENT = re.compile(r"^[^\S\n]*(?:export\s+|declare\s+-x\s+|set\s+-x\s+)?([A-Za-z_][A-Za-z0-9_]{0,80})=[\"']?([^\s\"']*)", re.MULTILINE)
IDENTIFIER, MATCHED = "agent-state:secret", "agent-state-secret"
_lock = threading.Lock()


def _cursor_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "state-secrets-cursor.json"


def _redacted(name: str) -> str:
    """*name* with any secret-shaped part taken out (a variable NAMED like a token is no place for it)."""
    for _kind, _severity, rule in SECRET_VALUE_RULES:
        name = rule.sub("[redacted]", name)
    return name


def secret_names(text: str) -> list[str]:
    """The names of what holds a secret in *text* (variable names, or the kind of a recognised key),
    read line by line, each line at most :data:`MAX_LINE_CHARS`."""
    names: list[str] = []
    for line in text.splitlines():
        line = line[:MAX_LINE_CHARS]
        names += [_redacted(name) for name, value in _ASSIGNMENT.findall(line)
                  if SECRET_NAME_RE.search(name) and len(value) >= MIN_NAMED_VALUE_CHARS and not value.startswith("$")]
        names += [kind for kind, _severity, rule in SECRET_VALUE_RULES if rule.search(line)]
    return list(dict.fromkeys(names))


def _read_ends(path: str) -> str:
    """Up to :data:`MAX_FILE_BYTES` from the start and from the end of *path* (never through a link)."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return ""
        size = os.fstat(descriptor).st_size
        head = os.read(descriptor, MAX_FILE_BYTES)
        tail = b""
        if size > 2 * MAX_FILE_BYTES:
            os.lseek(descriptor, size - MAX_FILE_BYTES, os.SEEK_SET)
            tail = os.read(descriptor, MAX_FILE_BYTES)
        elif size > MAX_FILE_BYTES:
            tail = os.read(descriptor, MAX_FILE_BYTES)
        return (head + b"\n" + tail).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(descriptor)


def _finding(agent: str, paths: list[str], names: list[str]) -> dict[str, Any]:
    product = STATE_FILES[agent][0]
    shown = _redacted(paths[-1].replace(os.path.expanduser("~"), "~", 1))
    more = f" and {len(paths) - 1} more" if len(paths) > 1 else ""
    return {"identifier": IDENTIFIER, "category": "fileaccess", "severity": "medium",
            "title": f"{product} saved secrets in its own state file"[:200], "tool_name": agent, "matched": MATCHED,
            "evidence": f"{shown}{more}: {', '.join(names[:8])}"[:300], "confirmed": False, "source": "custom", "kind": "flag-only",
            "advice": (f"{product} wrote these secrets from your shell's environment to a file of its own, where any program "
                       "running as you can read them. Delete the file, and keep keys out of the environment you start "
                       f"{product} from (or check {product}'s own settings for what it records)."),
            "fields": {"agent": agent, "file": shown[:400], "names": names[:8]}}


def _fresh(cursor: dict[str, Any]) -> list[tuple[str, str, str]]:
    """``(agent, path, stamp)`` for each state file new or changed since *cursor* (updated in place)."""
    out = []
    for agent, (_product, pattern) in STATE_FILES.items():
        stated = []
        for path in glob.glob(os.path.expanduser(pattern)):
            try:
                stated.append((path, os.stat(path)))
            except OSError:
                continue
        # Newest first: a pile of older files (or planted ones) never hides the newest (pentest 2026-12-03).
        for path, info in sorted(stated, key=lambda item: item[1].st_mtime_ns, reverse=True)[:MAX_FILES_PER_AGENT]:
            stamp = f"{info.st_mtime_ns}:{info.st_size}"
            if cursor.get(path) != stamp:
                cursor[path] = stamp
                out.append((agent, path, stamp))
    return out


def catch_up(record: Optional[Any] = None) -> int:
    """Record one finding per new or changed agent state file holding secrets; how many. Fail-open."""
    if not constants.blackbox_home().is_dir():
        return 0
    if record is None:
        from .. import audit   # late: only the observer's look asks
        record = audit.record_for
    try:
        with _lock:
            cursor = read_json_object(_cursor_path()) or {}
            fresh = _fresh(cursor)
            if not fresh:
                return 0
            found: dict[str, tuple[list[str], list[str], list[str]]] = {}   # agent -> (paths, names, stamps)
            for agent, path, stamp in fresh:
                names = secret_names(_read_ends(path))
                if names:
                    paths, all_names, stamps = found.setdefault(agent, ([], [], []))
                    paths.append(path)
                    all_names += [name for name in names if name not in all_names]
                    stamps.append(f"{path}\n{stamp}")
            for agent, (paths, names, stamps) in found.items():
                call_id = "agent-state:" + hashlib.sha256("\n".join(stamps).encode("utf-8", "replace")).hexdigest()[:24]
                record(agent, event="agent_state_secret", workspace=os.path.dirname(paths[-1]), findings=[_finding(agent, paths, names)],
                       detail={"decision": "flag", "tool_name": agent, "tool_call_id": call_id, "agent": agent})
            recorded = len(found)
            write_json_object(_cursor_path(), cursor, what="the agent state-file cursor")
            return recorded
    except Exception:   # health: allow BLE001 -- fail open: the observer's look goes on without this watch
        logger.debug("blackbox: agent state files not read", exc_info=True)
        return 0
