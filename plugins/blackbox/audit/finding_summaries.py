"""A finding as the audit logs keep it: the bounded, redacted summary of one detection finding (``_finding_summary``),
what a rule of the person's own keeps of its fields, and where an injection was met (a closed word, never content).
Split from ``findings.py`` (the size alarm); ``findings`` writes these summaries and re-exports the names.
"""

from __future__ import annotations

import secrets
import time
from typing import Any

from ..kernel import constants
from . import redaction

#: A finding row's occurrence id: 128 random bits, hex (DEC-290).
OCCURRENCE_BYTES = 16


def _finding_summary(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "identifier": finding.get("identifier"),
        # WHY one id per row, in both logs: the identifier names the threat, so a read by it could answer another
        # session's row (DEC-290, privacy review L1); the conversation is read, audited and deleted by this id alone.
        "occurrence": secrets.token_hex(OCCURRENCE_BYTES),
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "title": finding.get("title") and redaction.sanitize_text(str(finding["title"]), 300),
        "framework": finding.get("framework") or "hermes",
        "tool_name": finding.get("tool_name"),
        "evidence": redaction.sanitize_text(str(finding.get("evidence") or ""), 700),
        "confirmed": bool(finding.get("confirmed", True)),
        "candidate": bool(finding.get("candidate", not finding.get("confirmed", True))),
        "source": str(finding.get("source") or ("public" if finding.get("confirmed", True) else "heuristic")),
        "ts": time.time(),
        # threat profiles: the sighting the guard attached; it and the title pass the redactor too (review 2026-11-28).
        "sighting": {redaction.sanitize_text(str(k), 64): redaction.sanitize_text(str(v), 128) for k, v in (finding.get("sighting") or {}).items()},
        # Where an injection was met — a closed word (constants.INJECTION_CONTEXTS), never content.
        "found_in": _found_in(finding),
        # What the person should do now (a landed package: its removal command and the
        # install-scripts warning, KI-603) — Blackbox's own words, bounded.
        **({"advice": redaction.sanitize_text(str(finding["advice"]), 500)} if finding.get("advice") else {}),
        # A rule of the person's own (source "custom": File Shield, protected paths) is never shared;
        # its fields (the item, path and route) are what the hits list shows, so they are kept,
        # redacted and bounded. Every other finding keeps none (unchanged).
        **({"fields": _local_fields(finding)} if finding.get("source") == "custom" else {}),
    }


def _local_fields(finding: dict[str, Any]) -> dict[str, str]:
    fields = finding.get("fields")
    if not isinstance(fields, dict):
        return {}
    return {str(key)[:32]: redaction.sanitize_text(str(value), 400) for key, value in list(fields.items())[:8]
            if isinstance(value, (str, int, float, bool))}


def _found_in(finding: dict[str, Any]) -> str:
    """The closed context an injection finding was met in ("in-tool-output", …), or ""."""
    fields = finding.get("fields")
    context = fields.get("context") if isinstance(fields, dict) else None
    return context if context in constants.INJECTION_CONTEXTS else ""


# ---------------------------------------------------------------------------
# File-access visibility log ($BLACKBOX_HOME/file_access.jsonl)
# ---------------------------------------------------------------------------
