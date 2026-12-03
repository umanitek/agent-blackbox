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
import threading
from pathlib import Path
from typing import Any, Optional

from ..kernel import constants
from ..kernel.bounded_files import read_json_object, read_small_text, write_json_object
from ..kernel.redaction import SECRET_NAME_RE, SECRET_VALUE_RULES

logger = logging.getLogger(__name__)

#: ``agent id → (product name, files under the home folder that hold its saved shell state)``.
STATE_FILES = {"codex": ("Codex", "~/.codex/shell_snapshots/*"),
               "claude-code": ("Claude Code", "~/.claude/shell-snapshots/*")}
MAX_FILES_PER_AGENT = 64
MAX_FILE_BYTES = 512 * 1024
#: A value given to a secret-named variable counts from this length (shorter ones are flags, ports, booleans).
MIN_NAMED_VALUE_CHARS = 16
_ASSIGNMENT = re.compile(r"^\s*(?:export\s+|declare\s+-x\s+|set\s+-x\s+)?([A-Za-z_][A-Za-z0-9_]{0,80})=[\"']?([^\s\"']*)", re.MULTILINE)
IDENTIFIER, MATCHED = "agent-state:secret", "agent-state-secret"
_lock = threading.Lock()


def _cursor_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "state-secrets-cursor.json"


def secret_names(text: str) -> list[str]:
    """The names of what holds a secret in *text* (variable names, or the kind of a recognised key)."""
    names = [name for name, value in _ASSIGNMENT.findall(text)
             if SECRET_NAME_RE.search(name) and len(value) >= MIN_NAMED_VALUE_CHARS and not value.startswith("$")]
    names += [kind for kind, _severity, rule in SECRET_VALUE_RULES if rule.search(text)]
    return list(dict.fromkeys(names))


def _finding(agent: str, paths: list[str], names: list[str]) -> dict[str, Any]:
    product = STATE_FILES[agent][0]
    shown = paths[-1].replace(os.path.expanduser("~"), "~", 1)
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
        for path in sorted(glob.glob(os.path.expanduser(pattern)))[:MAX_FILES_PER_AGENT]:
            try:
                info = os.stat(path)
            except OSError:
                continue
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
                names = secret_names(read_small_text(path, MAX_FILE_BYTES, nofollow=True) or "")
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
