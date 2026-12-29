"""Sandbox refusals the helper could not keep, said as that.

The helper keeps each refusal until the dashboard takes it. Two things can still be missing, and it reports
both once the watch-plan announces the kinds (``refusals.KINDS``, LES-226):

* ``{"kind": "sandbox_refusals_dropped", "ts", "refused": <kind label>, "count": n}`` — its store was full, so
  it dropped *n* refusals of one kind;
* ``{"kind": "sandbox_refusals_gap", "ts", "since", "agents": "running" | "none" | "unknown"}`` — it read no
  refusals from *since* to *ts* (it was stopped, or the system log's reader ended). *agents*: whether an agent
  ran inside the sandbox in that time.

Each is recorded under :data:`EVENT`, never as a refusal (``sandbox_deny``): nothing here says what was refused.
A gap is a HIGH finding unless no agent was running; then nothing can be missing, and it is a plain history line.

Usage::

    if event["kind"] in refusal_gaps.KINDS:
        kept = refusal_gaps.record(event, now)      # False: malformed, the caller counts it
"""

from __future__ import annotations

import re
import time
from typing import Any, Mapping

DROPPED, GAP = "sandbox_refusals_dropped", "sandbox_refusals_gap"
KINDS = (DROPPED, GAP)
#: The audit event of both.
EVENT = "sandbox_refusals_missing"
#: *agents* when no sandboxed agent ran in the gap. Every other word, one not known here included, is not "none".
NO_AGENTS = "none"
_LABEL = re.compile(r"[a-z][a-z-]{0,31}")
_MAX_TIME = 4_102_444_800
_MAX_COUNT = 10**9


def _whole(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _at(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))


def _finding(identifier: str, severity: str, title: str, evidence: str, advice: str) -> dict[str, Any]:
    return {"identifier": identifier, "category": "fileaccess", "severity": severity, "source": "custom", "kind": "flag-only",
            "title": title, "matched": identifier.split(":", 1)[1], "confirmed": False, "evidence": evidence, "advice": advice}


def record(event: Mapping[str, Any], now: float) -> bool:
    """Records *event* (one of :data:`KINDS`) at the time it names; False when it is malformed."""
    ts = event.get("ts")
    if not _whole(ts, 0, _MAX_TIME):
        return False
    return (_record_gap if event.get("kind") == GAP else _record_dropped)(event, float(min(ts, now)))


def _record_dropped(event: Mapping[str, Any], at: float) -> bool:
    label, count = event.get("refused"), event.get("count")
    if not isinstance(label, str) or not _LABEL.fullmatch(label) or not _whole(count, 1, _MAX_COUNT):
        return False
    _write(at, {"decision": "flag", "refused": label, "count": count}, _finding(
        "files:sandbox-refusals-dropped", "medium", f"{count} {label} sandbox refusal(s) were not kept while the dashboard was away",
        f"{count} {label} refusal(s) dropped",
        "The sandbox stopped each one. Blackbox's store for refusals was full, so only their number was kept."))
    return True


def _record_gap(event: Mapping[str, Any], at: float) -> bool:
    since, agents = event.get("since"), event.get("agents")
    if not _whole(since, 0, int(at)) or not isinstance(agents, str):
        return False
    span = f"{_at(since)} to {_at(at)} UTC"
    detail = {"decision": "flag", "since": since, "until": int(at), "agents": agents[:32]}
    if agents == NO_AGENTS:
        _write(at, {**detail, "message": f"Sandbox refusals were not read from {span}. No agent was running in the sandbox."})
        return True
    _write(at, detail, _finding(
        "files:sandbox-refusals-gap", "high", "Sandbox refusals may be missing from this history", span,
        f"Blackbox's system helper did not read the sandbox's refusals from {span}. The sandbox still stopped what it "
        "stops, but a refusal made in that time is not listed."))
    return True


def _write(at: float, detail: dict[str, Any], *findings: dict[str, Any]) -> None:
    from ... import audit
    from .protect import SANDBOX_AGENT
    audit.record_for(SANDBOX_AGENT, event=EVENT, findings=list(findings), detail=detail, at=at)


__all__ = ["DROPPED", "EVENT", "GAP", "KINDS", "record"]
