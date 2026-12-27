"""Where instances live: in memory for the live view, on disk for history.

One writer (the dashboard process). Records are kept in a dict and flushed to
``$BLACKBOX_HOME/agent-hooks/instances/index.json`` at most every :data:`FLUSH_SECONDS` (and when
an instance ends), so a hook event costs a dict update, not a file rewrite. Each instance's
actions are appended to its own bounded ``actions/<name>.jsonl``. Bounded: ended instances older
than the person's ``agent_activity.history_days`` (:func:`history_days`; 30 unless set) go, and
the oldest go first past :data:`MAX_INSTANCES`. A prompt's text, when the person had it kept, is
removed by :func:`strip_text`.

Pattern: **Repository** — callers see ``get`` / ``put`` / ``all`` / ``append_action`` /
``actions``, never the files.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import asdict, fields
from pathlib import Path
from typing import Iterable, Optional

from ...kernel import constants, protected_defaults
from ...kernel.bounded_files import atomic_write, read_small_text
from ...kernel.config import agent_activity
from .model import Action, Instance, SeenRefusal

#: How long an ended instance stays in the history when the setting cannot be read
#: (``agent_activity.history_days`` in config.yaml; see :func:`history_days`).
HISTORY_DAYS = 30
#: How long one reading of those settings is reused (a flush happens every few seconds).
DAYS_MEMO_SECONDS = 60.0
#: Without a process to follow, an instance with no event for this long has ended, when
#: ``agent_activity.quiet_minutes`` cannot be read.
QUIET_SECONDS = 30 * 60.0
MAX_INSTANCES = 4000
#: The most actions kept per instance (later ones are counted, not listed).
MAX_ACTIONS = 2000
FLUSH_SECONDS = 2.0
MAX_INDEX_BYTES = 8 * 1024 * 1024
MAX_ACTIONS_BYTES = 2 * 1024 * 1024

_lock = threading.RLock()
_changed = threading.Condition(_lock)
_state: dict[str, object] = {"loaded": False, "instances": {}, "cursor": 0, "dirty": False, "flushed": 0.0}
_days: dict[str, float] = {"at": 0.0, "days": float(HISTORY_DAYS), "quiet": QUIET_SECONDS}
#: How many entries of each timeline file hold a prompt's text (:func:`count_text`); every write that changes one forgets it
#: (:func:`_text_changed`). ``_texts_lock`` guards the two for a moment, ``_counting`` lets one count read the files at a time.
_texts: dict[Path, int] = {}
_text_writes = [0]
_texts_lock, _counting = threading.Lock(), threading.Lock()
_FIELDS = {item.name for item in fields(Instance)}


def folder() -> Path:
    """The agent records folder: the kernel's one definition (``protected_defaults.AGENT_TIMELINES``), which the
    hooks and every sandbox profile close to agents."""
    return constants.blackbox_home().joinpath(*protected_defaults.AGENT_TIMELINES)


def _action(row: object) -> Optional[Action]:
    """One saved timeline row as an :class:`Action` (None for anything else)."""
    if not isinstance(row, dict):
        return None
    try:
        return Action(float(row["ts"]), str(row["kind"]), str(row.get("tool", "")), str(row.get("what", "")),
                      str(row.get("verdict", "")), str(row.get("reason", "")), str(row.get("text", "")),
                      row.get("late") is True)
    except (KeyError, TypeError, ValueError):
        return None


def _seen_refusals(rows: object) -> list[SeenRefusal]:
    """The refusal count's saved memory of one instance (rows that do not fit are dropped)."""
    out = []
    for row in rows if isinstance(rows, list) else []:
        try:
            out.append(SeenRefusal(str(row["key"]), str(row["source"]), str(row["what"]), float(row["start"]), float(row["end"]),
                                   int(row["call_seq"]), row.get("paired") is True))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return out


def _load() -> dict[str, Instance]:
    """The instances dict, read from disk once per process (a damaged file starts empty)."""
    if not _state["loaded"]:
        found: dict[str, Instance] = {}
        try:
            rows = json.loads(read_small_text(str(folder() / "index.json"), MAX_INDEX_BYTES) or "{}").get("instances", [])
            for row in rows if isinstance(rows, list) else []:
                if isinstance(row, dict) and isinstance(row.get("key"), str):
                    values = {name: value for name, value in row.items() if name in _FIELDS}
                    values["last_action"] = _action(values.get("last_action"))
                    values["seen_refusals"] = _seen_refusals(values.get("seen_refusals"))
                    found[row["key"]] = Instance(**values)
        except (ValueError, TypeError):
            found = {}
        _state.update(loaded=True, instances=found)
    return _state["instances"]   # type: ignore[return-value]


def reset() -> None:
    """Forget what is in memory (tests; a new ``BLACKBOX_HOME``)."""
    with _lock:
        _state.update(loaded=False, instances={}, cursor=0, dirty=False, flushed=0.0)
        _days.update(at=0.0, days=float(HISTORY_DAYS), quiet=QUIET_SECONDS)
    with _texts_lock:
        _texts.clear()


def get(key: str) -> Optional[Instance]:
    with _lock:
        return _load().get(key)


def all_instances() -> list[Instance]:
    with _lock:
        return list(_load().values())


def cursor() -> int:
    with _lock:
        return int(_state["cursor"])   # type: ignore[arg-type]


def put(instance: Instance, *, flush: bool = False) -> None:
    """Keep *instance* and wake every reader waiting for a change."""
    with _changed:
        _load()[instance.key] = instance
        _state["cursor"] = int(_state["cursor"]) + 1   # type: ignore[arg-type]
        _state["dirty"] = True
        if flush or time.time() - float(_state["flushed"]) >= FLUSH_SECONDS:   # type: ignore[arg-type]
            _flush()
        _changed.notify_all()


def touch() -> None:
    """Something outside the instances changed what the live view shows (a process came or went)."""
    with _changed:
        _state["cursor"] = int(_state["cursor"]) + 1   # type: ignore[arg-type]
        _changed.notify_all()


def wait_for_change(since: int, seconds: float) -> int:
    """The cursor once it has moved past *since*, or after *seconds* (a long-poll's wait)."""
    deadline = time.monotonic() + max(0.0, seconds)
    with _changed:
        while int(_state["cursor"]) <= since:   # type: ignore[arg-type]
            left = deadline - time.monotonic()
            if left <= 0 or not _changed.wait(left):
                break
        return int(_state["cursor"])   # type: ignore[arg-type]


def _setting(name: str, default: float) -> float:
    """One ``agent_activity`` setting, read from the config at most once a minute (a flush and
    the observer's look happen every few seconds); an unreadable config keeps the last value."""
    with _lock:
        if time.monotonic() - _days.get("at", 0.0) >= DAYS_MEMO_SECONDS or not _days.get("at"):
            try:
                found = agent_activity()
                _days.update(at=time.monotonic(), days=float(found.history_days), quiet=float(found.quiet_minutes) * 60)
            except Exception:   # health: allow BLE001 -- an unreadable config keeps the last known values
                _days["at"] = time.monotonic()
        return float(_days.get(name, default))


def history_days() -> int:
    """The person's retention for ended instances (``agent_activity.history_days``; 30 unless set)."""
    return int(_setting("days", HISTORY_DAYS))


def quiet_seconds() -> float:
    """After how long without an event an instance with no process to follow has ended
    (``agent_activity.quiet_minutes``; 30 minutes unless set)."""
    return _setting("quiet", QUIET_SECONDS)


def _prune(instances: dict[str, Instance]) -> list[str]:
    horizon = time.time() - history_days() * 86400
    gone = [key for key, item in instances.items() if item.ended is not None and item.last < horizon]
    left = sorted((item for key, item in instances.items() if key not in gone), key=lambda item: item.last)
    gone += [item.key for item in left[:max(0, len(left) - MAX_INSTANCES)]]
    for key in gone:
        instances.pop(key, None)
    return gone


def _flush() -> None:
    instances = _load()
    for key in _prune(instances):
        _actions_path(key).unlink(missing_ok=True)
    try:
        folder().mkdir(parents=True, exist_ok=True)
        atomic_write(folder() / "index.json", json.dumps({"instances": [asdict(item) for item in instances.values()]}))
    except OSError:
        return   # the next change tries again; the live view is in memory
    _state.update(dirty=False, flushed=time.time())


def flush() -> None:
    with _lock:
        if _state["dirty"]:
            _flush()


def _actions_path(key: str) -> Path:
    return folder() / "actions" / (hashlib.sha256(key.encode("utf-8")).hexdigest()[:24] + ".jsonl")


def append_action(key: str, action: Action, count: int) -> None:
    """Add *action* to *key*'s timeline while it has room (*count* = actions recorded so far)."""
    if count > MAX_ACTIONS:
        return
    path = _actions_path(key)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(action), ensure_ascii=False) + "\n")
    except OSError:
        return
    if action.text:
        _text_changed(path)


def actions(key: str, *, offset: int = 0, limit: int = 200) -> list[Action]:
    """*key*'s timeline, oldest first: lines *offset* to *offset* + *limit* (at most 500) of its file; a line that
    can not be read is skipped, so a page may come back shorter than *limit* while more follow."""
    return _readable(_timeline_lines(key)[offset:offset + max(1, min(limit, 500))])


def timeline(key: str) -> list[Action]:
    """Every readable entry of *key*'s timeline, oldest first, in one read of its capped file
    (:data:`MAX_ACTIONS_BYTES`). For a search by entry (the kept-prompt read): no page can end it early."""
    return _readable(_timeline_lines(key))


def _timeline_lines(key: str) -> list[str]:
    return (read_small_text(str(_actions_path(key)), MAX_ACTIONS_BYTES) or "").splitlines()


def _readable(lines: list[str]) -> list[Action]:
    out = []
    for line in lines:
        try:
            found = _action(json.loads(line))
        except ValueError:
            continue
        if found is not None:
            out.append(found)
    return out


def _timeline_files() -> list[Path]:
    try:
        return sorted((folder() / "actions").glob("*.jsonl"))
    except OSError:
        return []


def _rows_of(path: Path) -> list[dict]:
    rows = []
    for line in (read_small_text(str(path), MAX_ACTIONS_BYTES) or "").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _text_changed(path: Path) -> None:
    """*path*'s kept texts are not what they were: counted again when asked."""
    with _texts_lock:
        _text_writes[0] += 1
        _texts.pop(path, None)


def count_text() -> int:
    """How many timeline entries hold a prompt's text now. A file is read once, and again only after its kept texts changed.

    WHY never under the store's lock (BB-422): every hook's answer takes that lock, and the live view asks this every few
    seconds. Reading 1,220 past sessions' files took a busy dashboard up to ten seconds, longer than a hook may wait, and
    harmless calls were refused as not checked in time."""
    counts: dict[Path, int] = {}
    with _counting:
        for path in _timeline_files():
            with _texts_lock:
                known, writes = _texts.get(path), _text_writes[0]
            counts[path] = sum(bool(row.get("text")) for row in _rows_of(path)) if known is None else known
            with _texts_lock:
                if _text_writes[0] == writes:   # else a write came while it was read: read again at the next count
                    _texts[path] = counts[path]
        with _texts_lock:
            for gone in _texts.keys() - counts.keys():   # pruned
                del _texts[gone]
    return sum(counts.values())


def strip_text(older_than: Optional[float] = None) -> int:
    """Remove the prompt text from every timeline entry (or only those before *older_than*, a
    time); the entries themselves stay. Returns how many entries held text."""
    removed = 0
    for path in _timeline_files():
        if not _with_text(_rows_of(path), older_than):
            continue
        with _lock:   # only for a file it changes, read again: hooks wait for this lock (count_text), and a pruned file stays gone
            rows = _rows_of(path)
            hit = _with_text(rows, older_than)
            for row in hit:
                row.pop("text", None)
            try:
                if hit:
                    atomic_write(path, "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows))
            except OSError:
                continue
            removed += len(hit)
            _text_changed(path)
    return removed


def _with_text(rows: list[dict], older_than: Optional[float]) -> list[dict]:
    return [row for row in rows if row.get("text") and (older_than is None or float(row.get("ts") or 0) < older_than)]


def replace_all(instances: Iterable[Instance]) -> None:
    """Tests: start from exactly these instances."""
    with _lock:
        _state.update(loaded=True, instances={item.key: item for item in instances}, dirty=True)
