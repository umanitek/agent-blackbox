"""The local JSONL log files under ``$BLACKBOX_HOME`` and their size cap.

Append-only JSON-lines writes under one process lock, trimmed to a bounded
size; file discovery for findings/audit logs across protected agents.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
import secrets
import threading
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional, TypeVar
from ..kernel import agent_hosts, constants, event_log, protected_defaults
from ..kernel.bounded_files import append_line, atomic_write, file_lock, read_jsonl
from . import tamper

logger = logging.getLogger(__name__)

T = TypeVar("T")

#: Set inside :func:`sandbox_run`: every log, ledger and cooldown this module's
#: callers write goes to ``$BLACKBOX_HOME/sandbox/`` instead (2026-10-21). A
#: ContextVar, so a share thread started with ``contextvars.copy_context()``
#: inherits it and two concurrent runs never see each other's setting.
_SANDBOX_RUN: contextvars.ContextVar[bool] = contextvars.ContextVar("blackbox_sandbox_run", default=False)
SANDBOX_DIR = "sandbox"


@contextlib.contextmanager
def sandbox_run() -> Iterator[None]:
    """Run a block whose local records must stay out of the real logs (Pattern: Context Object).

    Usage::

        with audit.sandbox_run():
            hooks.on_pre_tool_call(...)   # findings, activity, share ledger -> sandbox/
    """
    token = _SANDBOX_RUN.set(True)
    try:
        yield
    finally:
        _SANDBOX_RUN.reset(token)


def in_sandbox_run() -> bool:
    """True inside :func:`sandbox_run`."""
    return _SANDBOX_RUN.get()

# ---------------------------------------------------------------------------
# Bounded JSONL logs
# ---------------------------------------------------------------------------

_LOG_MAX_BYTES = 8 * 1024 * 1024  # trim each log at 8 MB
_LOG_KEEP_BYTES = 4 * 1024 * 1024  # keep the most recent ~4 MB after trimming
#: When a FINDINGS log is trimmed, the refused, high and critical findings in the part being dropped
#: are carried over in a short form, this much at most (newest first). WHY: a trim kept the newest
#: half whatever it held, so an agent that made a few hundred flagged calls with long context
#: rolled an earlier critical finding out of the log (security review 2026-12-03), and then a
#: MEDIUM refusal, carried by severity only (LOOP-002 cycle 19, N11).
_CARRIED_OVER_BYTES = 1024 * 1024
_CARRIED_SEVERITIES = ("high", "critical")
#: The longest text value a carried-over row keeps in its detail (ids, tool name, a path).
_CARRIED_FIELD_CHARS = 300
#: The most refused ids a carried-over row keeps of its ``detail["blocked"]`` (what marks it refused).
_CARRIED_BLOCKED_IDS = 20
_lock = threading.Lock()
#: One lock file per log folder, shared by every agent process that writes there.
_LOGS_LOCK_FILE = ".logs.lock"
#: The longest a record waits for another process's append or trim. A hook must never
#: stall on a lock: past this, the record goes to a side file (:data:`_PENDING_DIR`).
_LOGS_LOCK_WAIT_S = 0.5
#: Beside the logs: records written while another process held the lock, one file each, named
#: ``<log name>.<pid>.<random>``. No trim touches them; the next writer holding the lock moves
#: them into their log (:func:`_merge_pending`).
_PENDING_DIR = protected_defaults.PENDING_RECORDS[-1]   # a kernel closed record (no agent reads it)
#: The most side files one locked append moves in (keeps one append bounded; the rest wait).
_PENDING_MERGE_MAX = 64


def _home() -> Path:
    home = constants.blackbox_home() / SANDBOX_DIR if _SANDBOX_RUN.get() else constants.blackbox_home()
    try:
        home.mkdir(parents=True, exist_ok=True)
    except Exception:  # pragma: no cover - defensive
        pass
    return home


def log_file(place: tuple[str, ...], framework: str = "") -> Path:
    """The log at the kernel's *place* (``protected_defaults.AGENT_FINDINGS`` or ``AGENT_AUDIT``, both closed records no
    agent reads) in the current home; with *framework*, that agent's own beside it (``findings.<framework>.jsonl``,
    matched by ``protected_defaults.CLOSED_RECORD_PATTERNS``)."""
    *folders, name = place
    if framework:
        stem, _, extension = name.rpartition(".")
        name = f"{stem}.{framework}.{extension}"
    return _home().joinpath(*folders, name)


def _each_agents(place: tuple[str, ...]) -> list[tuple[Path, str]]:
    """Every other agent's own log beside *place*'s, with the agent the file name gives (``unknown`` when it gives none)."""
    out: list[tuple[Path, str]] = []
    own = log_file(place)
    stem = own.name.rpartition(".")[0]
    for extra in sorted(own.parent.glob(f"{stem}.*.jsonl")):   # a missing folder globs to nothing
        parts = extra.name.split(".")
        out.append((extra, parts[1] if len(parts) == 3 else "unknown"))
    return out


# ---------------------------------------------------------------------------
# Whole-log reads, cached by what is on disk
# ---------------------------------------------------------------------------

_read_cache: dict[str, tuple[tuple, Any]] = {}
_read_cache_lock = threading.Lock()


def _signature(paths: Iterable[Path]) -> tuple:
    """(path, mtime_ns, size) per file — what makes a parsed log stale. A missing file
    is part of the signature too, so its arrival invalidates the entry."""
    out = []
    for path in paths:
        try:
            st = path.stat()
            out.append((str(path), st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((str(path), None, None))
    return tuple(out)


def cached(key: str, paths: Iterable[Path], build: Callable[[], T]) -> T:
    """``build()``'s result for *key*, rebuilt only when any of *paths* changed on disk.

    Why: the dashboard polls every 4 s and several readers parse, dedupe and sort
    every log in the home per request — up to 16 MB twice per poll for a page of
    50 (review 2026-10-22). Appends change a file's size, trims change its mtime,
    so (mtime, size) per file is a safe staleness key. Callers treat the value as
    read-only; the same object is handed to every caller until the logs change.
    """
    signature = _signature(paths)
    with _read_cache_lock:
        hit = _read_cache.get(key)
        if hit is not None and hit[0] == signature:
            return hit[1]
    value = build()
    with _read_cache_lock:
        _read_cache[key] = (signature, value)
    return value


def append_finding(path: Path, row: dict[str, Any], framework: str) -> None:
    """Append one finding *row* to its log, then announce it on the engine's event stream (``GET /api/v1/events``).
    The row is written first and ``event_log.emit`` never raises, so a failed event never costs the record
    (LES-226)."""
    _append_jsonl(path, row)
    finding = row.get("finding") or {}
    detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
    agent = framework or str(finding.get("framework") or "")   # the Hermes guard's own rows name it on the finding
    event_log.emit("finding", str(finding.get("identifier") or ""), str(finding.get("title") or ""), agent=agent,
                   instance=agent_hosts.instance_key(agent, str(detail.get("session_id") or "")))   # its own only (U1)


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Append *record* to the log at *path*, trimming the log when it is past its cap.

    Several agent processes write the same logs, so the append and the trim happen under
    the folder's cross-process lock: a trim reads the tail and swaps it in while no one
    else is appending, so no record is lost and no reader sees a half-written log. When
    the lock cannot be had in :data:`_LOGS_LOCK_WAIT_S`, the record goes to a side file
    instead (a record is never dropped for a lock, and the hook never waits longer); the
    next append that holds the lock moves it into the log.

    WHY not append without the lock (review 2026-11-26): the holder may be trimming — it read
    the tail and is about to rename the kept tail over the log — and a record appended to the
    old file in that moment was lost with it."""
    # U+2028 / U+2029 written as their JSON escapes: raw, a line-splitting reader broke the record there
    # and skipped it, so an agent could make its own finding vanish (round 3 review, 2026-12-03).
    line = json.dumps(record, ensure_ascii=False).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    with _lock, _logs_lock(path) as locked:
        if locked is None:   # this process cannot use the lock at all: nobody trims through it either
            append_line(path, line)
        elif locked:
            _merge_pending(path)
            append_line(path, line)
            _trim_if_needed(path)
        else:
            _write_pending(path, line)


@contextlib.contextmanager
def _logs_lock(path: Path) -> Iterator[Optional[bool]]:
    """The cross-process lock for *path*'s folder: yields True when held, False when another
    process kept it past the wait, None when the lock file cannot be used here."""
    with contextlib.ExitStack() as held:
        try:
            locked: Optional[bool] = held.enter_context(file_lock(path.with_name(_LOGS_LOCK_FILE), timeout_s=_LOGS_LOCK_WAIT_S))
        except OSError as exc:
            logger.debug("blackbox: log lock unavailable (%s); writing without it", exc)
            locked = None
        yield locked


def _write_pending(path: Path, line: str) -> None:
    """Keep *line* for *path* in its own side file (written whole: a merger never reads half)."""
    name = f"{path.name}.{os.getpid()}.{secrets.token_hex(6)}"
    atomic_write(path.parent / _PENDING_DIR / name, line + "\n")


def _merge_pending(path: Path) -> None:
    """Move the side files kept for *path* into it, oldest first (the caller holds the logs lock).
    A side file is removed only after its record is in the log."""
    try:
        entries = [entry for entry in os.scandir(path.parent / _PENDING_DIR)
                   if entry.name.startswith(path.name + ".") and ".tmp." not in entry.name]
    except OSError:   # no side folder: the usual case, one failed stat
        return
    entries.sort(key=lambda entry: entry.stat().st_mtime_ns)
    for entry in entries[:_PENDING_MERGE_MAX]:
        try:
            text = Path(entry.path).read_text(encoding="utf-8-sig")
            for line in text.split("\n"):
                if line.strip():
                    append_line(path, line)
            os.unlink(entry.path)
        except OSError as exc:
            logger.warning("blackbox: could not move a kept record into %s (%s); the next append tries again", path.name, exc)
            return


def _carried_over(dropped: bytes) -> bytes:
    """The refused, high and critical findings among the *dropped* lines of a findings log, each in a
    short form (its finding, ids, its refused ids and small detail values — never the conversation
    context), oldest first, the newest :data:`_CARRIED_OVER_BYTES` of them."""
    kept: list[bytes] = []
    size = 0
    for line in reversed(dropped.split(b"\n")):
        if not _may_be_carried(line):
            continue   # the cheap look first: most lines are never parsed
        try:
            row = json.loads(line)
        except ValueError:
            continue
        finding = row.get("finding") if isinstance(row, dict) else None
        detail = row.get("detail") if isinstance(row, dict) and isinstance(row.get("detail"), dict) else {}
        if not isinstance(finding, dict) or not (str(finding.get("severity") or "").lower() in _CARRIED_SEVERITIES
                                                 or tamper.is_refused(str(row.get("event") or ""), finding, detail)):
            continue
        blocked = detail.get("blocked")
        row["detail"] = {key: value for key, value in detail.items()
                         if isinstance(value, (int, float, bool)) or (isinstance(value, str) and len(value) <= _CARRIED_FIELD_CHARS)}
        if isinstance(blocked, list):   # what marks the row refused, so a reader still sees it as one
            row["detail"]["blocked"] = [str(item)[:_CARRIED_FIELD_CHARS] for item in blocked[:_CARRIED_BLOCKED_IDS]]
        row["carried_over"] = True
        short = json.dumps(row, ensure_ascii=True).encode("utf-8") + b"\n"
        if size + len(short) > _CARRIED_OVER_BYTES:
            break
        kept.append(short)
        size += len(short)
    return b"".join(reversed(kept))


def _may_be_carried(line: bytes) -> bool:
    """A cheap look before parsing: a serious severity word, a record that names a refused id (a
    non-empty ``"blocked"`` list) or a kernel refusal."""
    if any(b'"' + severity.encode() + b'"' in line for severity in _CARRIED_SEVERITIES):
        return True
    return (b'"blocked": [' in line and b'"blocked": []' not in line) or tamper.KERNEL_REFUSAL_EVENT.encode() in line


def _trim_if_needed(path: Path) -> None:
    """Keep the tail of *path* when it grows past the cap (whole lines only), and — for a findings
    log — the serious findings of the part dropped (:func:`_carried_over`). The caller holds the
    logs lock; what is kept replaces the log in one rename."""
    try:
        if path.stat().st_size <= _LOG_MAX_BYTES:
            return
        with path.open("rb") as fh:
            whole = fh.read()
        # The tail starts on a whole line: the part before it is what the trim drops.
        cut = whole.find(b"\n", max(0, len(whole) - _LOG_KEEP_BYTES)) + 1
        head, tail = (whole[:cut], whole[cut:]) if cut else (b"", whole[-_LOG_KEEP_BYTES:])
        atomic_write(path, (_carried_over(head) if path.name.startswith("findings") else b"") + tail)
    except OSError as exc:
        logger.warning("blackbox: could not trim %s (%s); it keeps growing until a trim succeeds", path.name, exc)


def _findings_files() -> list[tuple[Path, str]]:
    """Return ``(path, default_framework)`` for every findings log in the home.

    ``findings.jsonl`` is the Hermes plugin's own log; sibling
    ``findings.<framework>.jsonl`` files come from other local agents (e.g.
    OpenClaw) sharing the same blackbox home. Framework is taken from each
    finding line when present, else the filename.
    """
    return [(log_file(protected_defaults.AGENT_FINDINGS), "hermes"), *_each_agents(protected_defaults.AGENT_FINDINGS)]


def findings_readable() -> bool:
    """True when every findings log that is there can be opened. WHY (DEC-385): the logs are closed to agents, and a
    refused read comes back as no rows — a 0 nobody read; a caller then says it could not tell."""
    for path, _framework in _findings_files():
        try:
            with open(path, "rb"):
                pass
        except FileNotFoundError:
            continue
        except OSError:
            return False
    return True


def _audit_files() -> list[tuple[Path, str]]:
    """Return routine audit logs for Hermes and every attached framework."""
    return [(log_file(protected_defaults.AGENT_AUDIT), "hermes"), *_each_agents(protected_defaults.AGENT_AUDIT)]


def _load_jsonl(path: Path, default_event: str) -> list[dict[str, Any]]:
    """Load a jsonl file, tagging each row with ``event=default_event`` when
    the line has no explicit event (e.g. file_access.jsonl, dependencies.jsonl)."""
    rows = read_jsonl(path)
    for row in rows:
        row.setdefault("event", default_event)
    return rows
