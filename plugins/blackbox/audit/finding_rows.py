"""One finding row as a typed record (engine SDK I1): what an audit log line or a live verdict's finding holds, read
once by the package that writes the format, so no caller reads its keys itself.

The audit log keeps findings as JSON lines (``findings.jsonl``), and a live verdict's findings are
``detection.Finding.to_dict()`` rows of the same shape. :meth:`FindingRow.of` reads either, every field to its plain
type (a time written as epoch seconds or ISO-8601 text, a rank that is no number, a ``found_in`` from the row or its
``fields.context``); what a caller may show of it (sanitising, caps) stays the caller's.

Usage::

    row = audit.FindingRow.of(audit.read_findings(limit=1)[0])
    row.identifier, row.severity, row.at, row.framework, row.session_id
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Optional


@dataclass(frozen=True)
class FindingRow:
    """One finding as the audit log or a verdict holds it, each field its plain type ("" / 0 / None when absent)."""

    identifier: str = ""
    #: This time it was met (128 random bits, hex; DEC-290); "" in a row written before it existed.
    occurrence: str = ""
    category: str = ""
    severity: str = ""
    title: str = ""
    source: str = ""
    confirmed: bool = False
    tool_name: str = ""
    kind: Optional[str] = None
    rule_subject: str = ""
    advice: str = ""
    at: Optional[float] = None
    framework: str = ""
    agent: str = ""
    workspace: str = ""
    matched: str = ""
    evidence: str = ""
    fields: Mapping[str, object] = field(default_factory=dict)
    display_key: str = ""
    display_rank: int = 0
    event: str = ""
    decision: str = ""
    found_in: str = ""
    session_id: str = ""
    #: The one tool call (or sandbox refusal) the row is about; "" when the row names none.
    tool_call_id: str = ""
    folder: str = ""
    after_install: bool = False

    @classmethod
    def of(cls, row: Mapping[str, object]) -> FindingRow:
        """*row* (an audit line or a verdict's finding) as a record; unknown keys are left out."""
        fields = row.get("fields") if isinstance(row.get("fields"), Mapping) else {}
        kind = row.get("kind")
        return cls(
            identifier=_text(row.get("identifier")), occurrence=_text(row.get("occurrence")), category=_text(row.get("category")), severity=_text(row.get("severity")),
            title=_text(row.get("title")), source=_text(row.get("source")), confirmed=bool(row.get("confirmed", False)),
            tool_name=_text(row.get("tool_name")), kind=str(kind) if kind else None, rule_subject=_text(row.get("rule_subject")),
            advice=_text(row.get("advice")), at=_at(row.get("ts") or row.get("time") or row.get("timestamp")),
            framework=_text(row.get("framework")), agent=_text(row.get("agent")), workspace=_text(row.get("workspace")),
            matched=_text(row.get("matched")), evidence=_text(row.get("evidence")), fields=dict(fields),
            display_key=_text(row.get("display_key")), display_rank=_rank(row.get("display_rank")), event=_text(row.get("event")),
            decision=_text(row.get("decision")), found_in=_text(row.get("found_in") or fields.get("context")),
            session_id=_text(row.get("session_id")), tool_call_id=_text(row.get("tool_call_id")), folder=_text(row.get("folder")), after_install=row.get("after_install") is True)


def _text(value: object) -> str:
    return str(value or "")


def _at(value: object) -> Optional[float]:
    """A row's time (epoch seconds, or an ISO-8601 text) as unix seconds; None when it has none or can not be read."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return float(value)
    try:
        return datetime.fromisoformat(str(value)).timestamp() if value else None
    except ValueError:
        return None


def _rank(value: object) -> int:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


__all__ = ["FindingRow"]
