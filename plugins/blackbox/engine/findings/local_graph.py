"""The Local graph tab's read (``findings.local_graph``, ``GET /api/v1/local-graph``; BB-134): this
machine's sessions, events and threats as public records (``models.LocalGraph``), Adapter over
``audit.read_local_activity`` — the one session reconstruction the old page and the trader events use.

Usage::

    local_graph()                    # -> LocalGraph: the real sessions
    local_graph(playground=True)     # the owner's read in sandbox mode: the Playground's tests too, marked

WHY it copies field by field: the activity rows carry the conversation (a threat's ``context``, its ``evidence``,
the tool's ``action`` — its command), and the old route sends them whatever the person's switch says (BB-134). A
record names only what it may carry, so a field the rows gain later is never served by accident; the text is reached
through a threat's ``occurrence`` and the gated read alone.
"""

from __future__ import annotations

import math
from typing import Any, Mapping

from .. import models
from ..conversation import OCCURRENCE

#: The most sessions a read serves, of each kind (the old route's cap).
MAX_SESSIONS = 200
#: Sessions served when the caller does not say.
DEFAULT_SESSIONS = 60


def local_graph(*, playground: bool = False, sessions: int = DEFAULT_SESSIONS) -> models.LocalGraph:
    """The newest *sessions* sessions (1 … :data:`MAX_SESSIONS`) with their events and threats. *playground* (the
    owner's read while sandbox mode is on; the caller decides): the Playground's tests read again from the sandbox's
    own logs (``audit.sandbox_run``), merged in by start, each marked ``sandbox``, never counted in the totals."""
    from ... import audit
    limit = max(1, min(int(sessions), MAX_SESSIONS))
    real = audit.read_local_activity(max_sessions=limit)
    served = [_session(row, sandbox=False) for row in real.get("sessions") or ()]
    if playground:
        with audit.sandbox_run():
            tests = audit.read_local_activity(max_sessions=limit)
        served += [_session(row, sandbox=True) for row in tests.get("sessions") or ()]
        served.sort(key=lambda session: session.start, reverse=True)
    return models.LocalGraph(sessions=tuple(served), session_count=_int(real.get("sessionCount")),
                             threat_count=_int(real.get("threatCount")), sandbox=playground)


def _session(row: Mapping[str, Any], *, sandbox: bool) -> models.LocalSession:
    status = str(row.get("status") or "active")
    return models.LocalSession(
        id=_text(row.get("id")), short_id=_text(row.get("shortId")), agent=_text(row.get("agent")),
        model=_text(row.get("model")), status=status if status in models.SESSION_STATUSES else "ended",
        ended=row.get("ended") is True, start=_number(row.get("start")), end=_number(row.get("end")),
        duration_ms=_int(row.get("durationMs")), threat_count=_int(row.get("threatCount")),
        max_severity=_text(row.get("maxSeverity")), tool_count=_int(row.get("toolCount")), sandbox=sandbox,
        events=tuple(_event(event, sandbox=sandbox) for event in row.get("events") or () if isinstance(event, Mapping)))


def _event(row: Mapping[str, Any], *, sandbox: bool) -> models.LocalEvent:
    kind = str(row.get("type") or "")
    return models.LocalEvent(
        kind=kind if kind in models.EVENT_KINDS else "tool", at=_number(row.get("ts")), tool=_text(row.get("tool")),
        model=_text(row.get("model")), provider=_text(row.get("provider")), tool_call_id=_text(row.get("toolCallId")),
        result_status=_text(row.get("resultStatus")), duration_ms=_int(row.get("durationMs")),
        path=_text(row.get("path")), mode=_text(row.get("mode")), ecosystem=_text(row.get("ecosystem")),
        package=_text(row.get("name")), version=_text(row.get("version")),
        threats=tuple(_threat(threat, sandbox=sandbox) for threat in row.get("threats") or () if isinstance(threat, Mapping)))


def _threat(row: Mapping[str, Any], *, sandbox: bool) -> models.LocalThreat:
    # A test's occurrence is never served: the gated read reads the real logs only, so it would name nothing there.
    occurrence = _text(row.get("occurrence"))
    return models.LocalThreat(
        identifier=_text(row.get("identifier")), category=_text(row.get("category")) or "other",
        severity=_text(row.get("severity")) or "info", title=_text(row.get("title")), source=_text(row.get("source")),
        confirmed=row.get("confirmed") is True, tool=_text(row.get("tool")), at=_number(row.get("ts")),
        found_in=_text(row.get("found_in")), decision=_text(row.get("decision")),
        occurrence="" if sandbox or not OCCURRENCE.fullmatch(occurrence) else occurrence, sandbox=sandbox)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _number(value: Any) -> float:
    """A finite number the log holds, else 0 (a JSON answer can not carry NaN or infinity)."""
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    return float(value) if ok else 0.0


def _int(value: Any) -> int:
    return int(_number(value))
