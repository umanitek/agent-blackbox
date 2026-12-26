"""Recording and reading findings (what Blackbox flagged or blocked).

:func:`record` writes one finding (redacted, with bounded conversation
context); :func:`record_file_access` / :func:`record_dependency` write the
activity side-logs; :func:`read_findings` / :func:`count_findings` and the
framework helpers serve the CLI and dashboard.
"""

from __future__ import annotations

import copy
import logging
import time
from typing import Any, Optional

from ..kernel import agent_hosts, constants, protected_defaults
from ..kernel.bounded_files import read_jsonl
from . import finding_display, log_store, redaction, tamper
from .finding_summaries import _finding_summary

logger = logging.getLogger(__name__)


# Read-path caps for the conversation context on a finding row, so a huge log
# line can't bloat the ``/api/findings`` response.
_CONTEXT_MAX_TURNS = 16
_CONTEXT_TURN_CHARS = 3000
_CONTEXT_FIELD_CHARS = 6000


def _bounded_context(ctx: Any) -> Optional[dict[str, Any]]:
    """Normalize, redact, and bound a finding's local conversation ``context``.

    Shape ``{turns: [{role, text}], input, result, truncated}``, every field
    optional. Every text field passes through :func:`sanitize_text` so it is
    safe even if a caller forgot to redact. Returns ``None`` when empty; bad
    shapes degrade to ``None`` rather than raising (fail-open).
    """
    if not isinstance(ctx, dict):
        return None
    out: dict[str, Any] = {}
    cut = bool(ctx.get("truncated"))   # the caller's own cut, and below every cut made here
    raw_turns = ctx.get("turns")
    if isinstance(raw_turns, list) and raw_turns:
        cut = cut or len(raw_turns) > _CONTEXT_MAX_TURNS
        turns: list[dict[str, str]] = []
        for turn in raw_turns[-_CONTEXT_MAX_TURNS:]:
            if not isinstance(turn, dict):
                continue
            text = redaction.sanitize_text(str(turn.get("text") or ""), _CONTEXT_TURN_CHARS)
            cut = cut or text.endswith(redaction.TRUNCATED)
            if not text:
                continue
            turns.append({
                "role": str(turn.get("role") or "user")[:32],
                "text": text,
            })
        if turns:
            out["turns"] = turns
    for key in ("input", "result"):
        val = ctx.get(key)
        if isinstance(val, str) and val:
            out[key] = redaction.sanitize_text(val, _CONTEXT_FIELD_CHARS)
            cut = cut or out[key].endswith(redaction.TRUNCATED)
    if not out:
        return None
    if cut:   # WHY here: this is where the kept conversation is cut, so it is the one place that knows
        out["truncated"] = True
    return out


def finding_of(record: dict[str, Any]) -> dict[str, Any]:
    """The finding a findings.jsonl record holds — THE fallback every reader uses: ``finding``,
    else the first of ``findings`` (older rows), else ``{}``."""
    found = record.get("finding") or (record.get("findings") or [{}])[0] or {}
    return found if isinstance(found, dict) else {}


def is_confirmed(finding: dict[str, Any]) -> bool:
    """Whether a recorded finding came from a verified rule. The writer
    (:func:`_finding_summary`) always records it, defaulting to True; a row without it reads the
    same way in every view (the activity feed once read it as False, the findings list as True)."""
    return bool(finding.get("confirmed", True))


def _flatten_finding_row(rec: dict[str, Any], default_fw: str) -> dict[str, Any]:
    # Lift the per-line ``finding`` fields up to a dashboard-friendly row.
    finding = finding_of(rec)
    detail = rec.get("detail") or {}
    row = {
        "time": rec.get("iso") or rec.get("ts"),
        "ts": rec.get("ts") or 0,
        "event": rec.get("event"),
        "session_id": detail.get("session_id"),
        # A coding agent's sub-agent inside that session (hashed id, "" when none) — KI-588.
        "sub_agent": str(detail.get("sub_agent") or ""),
        "task_id": detail.get("task_id"),
        "turn_id": detail.get("turn_id"),
        # The one tool call (or sandbox refusal) this row is about: distinct calls stay distinct rows.
        "tool_call_id": str(detail.get("tool_call_id") or ""),
        "identifier": finding.get("identifier"),
        "occurrence": str(finding.get("occurrence") or ""),   # this time it was met ("" in a row written before DEC-290)
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "title": finding.get("title"),
        "framework": finding.get("framework") or rec.get("framework") or default_fw,
        "workspace": finding.get("workspace") or rec.get("workspace") or detail.get("workspace"),
        "tool_name": finding.get("tool_name") or detail.get("tool_name"),
        "evidence": finding.get("evidence") or finding.get("title"),
        "confirmed": is_confirmed(finding),
        "source": finding.get("source") or ("public" if is_confirmed(finding) else "heuristic"),
        # What the hook did with it: "block" | "flag" ("" for rows older than KI-189).
        "decision": str(detail.get("decision") or ""),
        agent_hosts.NOT_VERIFIED: detail.get(agent_hosts.NOT_VERIFIED) is True,   # from a note no hook proved it wrote
        # A local rule's own fields (the person's protected item, path, route) — see _finding_summary.
        "fields": finding.get("fields") if isinstance(finding.get("fields"), dict) else {},
        # Which agent of an OpenClaw profile acted ("" for Hermes rows: the workspace is the agent).
        "agent": str(detail.get("agent") or "")[:120],
        # Local-only conversation snapshot (redacted upstream).
        "context": _bounded_context(detail.get("context") or finding.get("context")),
        "found_in": finding.get("found_in") or "",
        "advice": str(finding.get("advice") or ""),
        # An install's package that already landed (the after-install check): the alert says how to remove it.
        "after_install": detail.get("after_install") is True,
        # The folder the agent works in, where the row's workspace names something else (a Hermes
        # row's workspace is its Hermes home — KI-603).
        "folder": str(detail.get("cwd") or ""),
    }
    # What the pages group on (one threat on screen) and which row stands for it — served, not re-derived.
    row["display_key"], row["display_rank"] = finding_display.display_key(row), finding_display.display_rank(row)
    return row


def _dedupe_finding_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse repeated findings emitted by multiple API calls in one turn. Two different tool
    calls (or sandbox refusals) are never one row: KI-538 (E2E full4) — 13 File Shield refusals in a
    session showed as 9, because rows with the same evidence in one session were taken as repeats."""
    deduped: dict[tuple, dict[str, Any]] = {}
    order: list[tuple] = []
    for row in rows:
        scope = row.get("turn_id") or row.get("task_id") or row.get("session_id") or row.get("time")
        key = (
            row.get("framework"),
            row.get("workspace"),
            row.get("event"),
            scope,
            row.get("identifier"),
            row.get("evidence"),
            row.get("tool_call_id") or "",
        )
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = row
            order.append(key)
            continue
        if (row.get("ts") or 0) < (existing.get("ts") or 0):
            deduped[key] = row
    return [deduped[key] for key in order]


def read_findings(limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """Return findings newest-first, paged, merged across every agent's log.

    Reads ``findings.jsonl`` plus any ``findings.<framework>.jsonl`` siblings —
    once per change on disk (:func:`log_store.cached`); pages are slices of
    that one parsed, deduped, sorted list. Empty on any error.
    """
    return _all_findings()[offset : offset + limit]


def finding_by_occurrence(occurrence: str) -> Optional[dict[str, Any]]:
    """A COPY of the one finding row met as *occurrence* (with its local ``context``); None for "" or no such row
    (DEC-290). A copy: the rows are one cached list every reader shares."""
    row = next((row for row in _all_findings() if occurrence and row.get("occurrence") == occurrence), None)
    return copy.deepcopy(row) if row is not None else None


def record_strict(event: str, detail: dict[str, Any]) -> bool:
    """One audit row (the same shape as every row, so the activity views show it) that says whether it was kept
    (``record`` never says): for a read the person must be able to see — when this answers False, the read is refused
    (DEC-290: a read nobody can see did not happen). True means kept: in the log, or, while another process holds the
    logs' lock, in the ``.pending-records`` side file the next append merges in. False: it could not be written (the
    disk, or a detail the log can not encode) — never an exception."""
    try:
        log_store._append_jsonl(log_store.log_file(protected_defaults.AGENT_AUDIT),
                                _row(event, detail, framework="", workspace=str(constants.hermes_home())))
        return True
    except (OSError, TypeError, ValueError):
        return False


def _all_findings() -> list[dict[str, Any]]:
    files = log_store._findings_files()
    key = f"findings:{log_store._home()}"
    return log_store.cached(key, [path for path, _ in files], lambda: _load_finding_rows(files))


def _load_finding_rows(files: list[tuple[Any, str]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path, default_fw in files:
        rows.extend(_flatten_finding_row(rec, default_fw) for rec in read_jsonl(path))   # object rows only
    rows = _dedupe_finding_rows(rows)
    # Newest-first across all logs; rows with no numeric ts keep insertion order.
    rows.sort(key=lambda r: r.get("ts") or 0, reverse=True)
    return rows


#: Rows scanned when counting how often each threat fired here (bounded).
_FIRED_SCAN_LIMIT = 5_000


def blocked_counts_by_identifier(limit: int = _FIRED_SCAN_LIMIT) -> dict[str, int]:
    """How many actions each threat identifier BLOCKED on this machine (newest
    *limit* findings whose hook decision was ``block``, KI-189). R10 uses it
    for "a revoked threat blocked N actions here"; a flag-only firing is not
    an action the operator lost."""
    counts: dict[str, int] = {}
    for row in read_findings(limit=limit):
        identifier = str(row.get("identifier") or "")
        if identifier and row.get("decision") == "block":
            counts[identifier] = counts.get(identifier, 0) + 1
    return counts


def count_findings(severity: str = "") -> int:
    """How many findings the logs hold, or only those of *severity* (``"critical"``): exact, from the one cached list."""
    return sum(1 for row in _all_findings() if not severity or str(row.get("severity") or "").lower() == severity)


def readable_findings_count() -> Optional[int]:
    """:func:`count_findings`, or None when a findings log is there but can not be read (``log_store.findings_readable``)."""
    return count_findings() if log_store.findings_readable() else None


#: Who records File Shield's OS-sandbox refusals: not an agent (any sandboxed agent's program), so
#: never listed as one (KI-538: the Agents page offered "agent-sandbox" with "Stop protecting").
SANDBOX_RECORDER = "agent-sandbox"
#: Who records a finding about a process Blackbox could not tell apart from an agent's (the owner key used from a
#: process it could not place): no agent, never the Hermes agent a row with no framework reads as (BB-LINUX-PENDING-ab777a).
UNIDENTIFIED_RECORDER = "unidentified"
#: Recorders whose logs are not an agent's.
NOT_AGENTS = frozenset({SANDBOX_RECORDER, UNIDENTIFIED_RECORDER})


def local_frameworks() -> list[str]:
    """Frameworks that have written findings into this shared home (for the dashboard's agent list;
    coding agents, ``agent_hosts.BY_ID``, are listed by their hooks, FIX-0583). Always ``hermes``."""
    out: list[str] = []
    for path, default_fw in log_store._findings_files():
        if path.exists() and default_fw not in out and default_fw not in NOT_AGENTS and default_fw not in agent_hosts.BY_ID:
            out.append(default_fw)
    return out


def local_active_frameworks() -> list[str]:
    """Frameworks with observed local Blackbox activity.

    Findings identify their framework explicitly through ``findings*.jsonl``;
    routine activity lives in ``audit.jsonl`` / ``audit.<framework>.jsonl``.
    """
    out = local_frameworks()
    for audit_path, framework in log_store._audit_files():
        if framework in out or framework in NOT_AGENTS or framework in agent_hosts.BY_ID or not audit_path.exists():
            continue
        try:
            if any(line.strip() for line in audit_path.read_text(encoding="utf-8-sig").splitlines()):
                if framework == "hermes":
                    out.insert(0, framework)
                else:
                    out.append(framework)
        except Exception:
            pass
    return out


# ---------------------------------------------------------------------------
# Recording
# ---------------------------------------------------------------------------


def record(
    *,
    event: str,
    findings: Optional[list[dict[str, Any]]] = None,
    detail: Optional[dict[str, Any]] = None,
) -> bool:
    """Append an audit record; on findings also append to findings.jsonl. Answers whether the rows were kept
    (False: the log could not be written); it never raises, so the hook path stays fail-open.

    *findings* are Finding dicts (evidence already redacted). *detail* is extra
    context (tool name, ids, args) and is redacted again here before writing.
    """
    # Profile-level identity is local-only and lets the dashboard keep
    # separate Hermes homes from inheriting each other's activity.
    return _record(event, findings, detail, framework="", workspace=str(constants.hermes_home()))


def record_for(framework: str, *, event: str, workspace: str = "",
               findings: Optional[list[dict[str, Any]]] = None, detail: Optional[dict[str, Any]] = None, at: Optional[float] = None) -> None:
    """:func:`record` for another local agent (*at*: when it happened, for one told later; now when None): written to ``audit.<framework>.jsonl`` and
    ``findings.<framework>.jsonl`` (the files every reader already merges), labelled with the
    *framework* and its *workspace*. *framework* must be a plain id without dots (``claude-code``)."""
    if not framework or "." in framework or "/" in framework:
        raise ValueError(f"not a framework id: {framework!r}")
    _record(event, [{**f, "framework": framework} for f in findings or []] or None, detail,
            framework=framework, workspace=workspace, at=at)


def _row(event: str, detail: Optional[dict[str, Any]], *, framework: str, workspace: str, at: Optional[float] = None) -> dict[str, Any]:
    """The ONE audit row shape (``_record``'s and ``record_strict``'s): when, which event, whose, the detail redacted."""
    now = time.time() if at is None else at
    base: dict[str, Any] = {"ts": now, "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "event": event,
                            "workspace": workspace}
    if framework:
        base["framework"] = framework
    if detail:
        # Redact the detail normally, but rebuild ``detail.context`` via ``_bounded_context``: a plain ``redact``
        # would re-clamp the conversation snapshot to the 1200-char ``input``/``prompt`` cap.
        raw_context = detail.get("context") if isinstance(detail, dict) else None
        base["detail"] = redaction.redact_detail(detail, event)
        bounded = _bounded_context(raw_context) if isinstance(raw_context, dict) else None
        if bounded:
            base["detail"]["context"] = bounded
        elif isinstance(base["detail"], dict):
            base["detail"].pop("context", None)
    return base


def _record(event: str, findings: Optional[list[dict[str, Any]]], detail: Optional[dict[str, Any]],
            *, framework: str, workspace: str, at: Optional[float] = None) -> bool:
    """The rows written; whether they were kept (the tamper count after them is bookkeeping: its failure is logged)."""
    try:
        base = _row(event, detail, framework=framework, workspace=workspace, at=at)
        summaries = [_finding_summary(f) for f in findings or []]   # one each: both logs carry its occurrence id
        if summaries:
            base["findingCount"], base["findings"] = len(summaries), summaries
        log_store._append_jsonl(log_store.log_file(protected_defaults.AGENT_AUDIT, framework), base)
        for summary in summaries:
            log_store.append_finding(log_store.log_file(protected_defaults.AGENT_FINDINGS, framework),
                                     {**base, "finding": summary}, framework)
    except Exception as exc:  # pragma: no cover - fail open  # health: allow BLE001 -- recording never stops the hook (moved from record)
        logger.debug("blackbox: audit record failed: %s", exc)
        return False
    try:
        tamper.note(event, findings, detail, tamper.acting_agent(framework, detail, NOT_AGENTS))   # every refusal passes here, whoever made it
    except Exception as exc:  # pragma: no cover - fail open  # health: allow BLE001 -- the rows are kept; a count never stops the hook
        logger.debug("blackbox: audit tamper count failed: %s", exc)
    return True


def record_file_access(tool: str, path: str, mode: str) -> None:
    """Append a file-access visibility record so a user can see what files
    their agent touched.

    Visibility log, distinct from findings: local-only, NEVER shared to SWM.
    The path is the point of the log, but a URL can carry a secret (a seed phrase in
    its query or its path, KI-377): it goes through the one redactor like every other
    logged text — an ordinary path comes out unchanged. Best-effort and fail-open.
    """
    try:
        now = time.time()
        log_store._append_jsonl(log_store.log_file(protected_defaults.AGENT_FILE_ACCESS), {
            "ts": now,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "tool": str(tool or "")[:120],
            "path": redaction.sanitize_text(str(path or ""), 1000),
            "mode": str(mode or "")[:16],
            "workspace": str(constants.hermes_home()),
        })
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: file access record failed: %s", exc)


def record_dependency(ecosystem: str, name: str, version: str, tool: str = "") -> None:
    """Append a dependency-install record.

    Lib-inventory trail: EVERY install is recorded (not only threats), so an
    operator can see every package an agent pulled in. Local-only visibility
    log, never shared to SWM; best-effort and fail-open.
    """
    try:
        now = time.time()
        log_store._append_jsonl(log_store.log_file(protected_defaults.AGENT_DEPENDENCIES), {
            "ts": now,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "ecosystem": str(ecosystem or "")[:40],
            "name": str(name or "")[:200],
            "version": str(version or "")[:80],
            "tool": str(tool or "")[:120],
            "workspace": str(constants.hermes_home()),
        })
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: dependency record failed: %s", exc)


def read_file_access(limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """Return file-access visibility records newest-first, paged."""
    rows = read_jsonl(log_store.log_file(protected_defaults.AGENT_FILE_ACCESS))
    return rows[::-1][offset : offset + limit]
