"""Today's guard and audit answers as the public records: a ``ToolCallVerdict`` as a ``Verdict``, a
finding row (``Finding.to_dict()`` or an audit row) as a ``Finding``.

Usage::

    to_verdict(guard.tool_call_verdict(...))   # -> models.Verdict
    to_finding(row)                            # -> models.Finding

Nothing is dropped for being unknown: a severity the contract does not name is "info" and a source it
does not name is the tier "local": Blackbox's own checks of this machine (secret, engine, helper, llm) are never
shared and never come from a graph, so an unnamed source is never shown as a community match (BB-127, DEC-315). ``matched``,
``evidence`` and ``fields`` reach an application only redacted and size-capped as the audit log writes them
(``audit.sanitize_text``): the same text today's ``/api/guard/verdict`` gives an agent's runtime about its own call,
never a secret's raw shape.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Mapping

from . import models
from .models.records import SEVERITIES, SOURCES, TIERS

if TYPE_CHECKING:   # the engine imports the packages lazily, inside its functions
    from .. import audit

#: The guard's decision words, and what each is in the contract (``""``: nothing was found).
_DECISIONS = {"": ("allow", False), "flag": ("flag", False), "flag (local override)": ("flag", True),
              "block": ("block", False)}
#: ``detection.Finding.source`` "public" is the verified graph; the built-in local checks are the tier "local".
_TIER_OF_SOURCE = {"public": "verified", "secret": "local", "engine": "local", "helper": "local", "llm": "local"}


#: The longest matched value and evidence line kept, and the most detector extras.
MAX_MATCHED, MAX_EVIDENCE, MAX_FIELDS, MAX_FIELD = 512, 2000, 32, 300
#: The longest name of the agent inside its host kept (``Finding.host_agent``).
MAX_HOST_AGENT = 120
#: The longest tool call id kept (``Finding.tool_call_id``; the activity trail's entries keep the same): redacted, then cut
#: there with no truncation mark, so an id is never longer than this.
MAX_TOOL_CALL_ID = 200


def _extras(value: object) -> dict[str, str]:
    from .. import audit
    if not isinstance(value, Mapping):
        return {}
    plain = [(str(name), item) for name, item in value.items() if isinstance(item, (str, int, float, bool))]
    return {audit.sanitize_text(name, 64): audit.sanitize_text(str(item), MAX_FIELD) for name, item in plain[:MAX_FIELDS]}


#: The context word of a finding met in the person's own prompt (``constants.INJECTION_CONTEXTS``).
PERSONS_PROMPT = "in-user-prompt"


def _found_in(row: audit.FindingRow) -> str:
    """Where an injection was met (the row's ``found_in`` or its ``fields.context``), a closed word or ""."""
    from ..kernel import constants
    return row.found_in if row.found_in in constants.INJECTION_CONTEXTS else ""


def agent_view(finding: models.Finding) -> models.Finding:
    """*finding* as any caller but the owner may see it: no rule id (S6: it would map the rules to probe), and — for a
    finding met in the person's own prompt — no ``evidence``, no ``matched`` and of its ``fields`` only the context
    word: those hold up to 200 characters of the person's conversation (the privacy review of DEC-290, item 5). Never the
    rule's ``source`` either: like the rule id, it would tell an agent which detector caught it (only the tier stays)."""
    if finding.found_in != PERSONS_PROMPT:
        return dataclasses.replace(finding, rule="", source="")
    return dataclasses.replace(finding, rule="", source="", evidence="", matched="", fields={"context": PERSONS_PROMPT})


def _source(row: audit.FindingRow) -> str:
    """The detector's word for where the rule came from, the ONE reading the tier is mapped from: none is public when
    confirmed, else heuristic (as the audit log writes it); a word this build does not name is a local check added
    later (DEC-315: never a community match), read as the engine's own ("engine", tier local), never passed on."""
    if not row.source:
        return "public" if row.confirmed else "heuristic"
    return row.source if row.source in SOURCES else "engine"


def to_finding(row: audit.FindingRow, *, blocking: bool = False) -> models.Finding:
    """The public record of one finding row (*blocking*: in a verdict, this finding blocks the call)."""
    from .. import audit
    source = _source(row)
    tier = _TIER_OF_SOURCE.get(source, source)   # the tier from the SAME source word, never a second reading of the row
    return models.Finding(
        id=row.identifier, category=row.category, severity=row.severity if row.severity in SEVERITIES else "info",
        title=row.title, tier=tier if tier in TIERS else "local", confirmed=row.confirmed, tool=row.tool_name,
        kind=row.kind, rule=row.rule_subject, advice=row.advice, at=row.at, agent=row.framework or row.agent,
        project=row.workspace, matched=audit.sanitize_text(row.matched, MAX_MATCHED),
        evidence=audit.sanitize_text(row.evidence, MAX_EVIDENCE), fields=_extras(row.fields), key=row.display_key,
        blocking=blocking, rank=row.display_rank, event=row.event[:64], decision=row.decision[:32],
        found_in=_found_in(row), session=row.session_id[:200], folder=row.folder[:4096], after_install=row.after_install,
        occurrence=row.occurrence[:64], source=source,
        host_agent=audit.sanitize_text(row.agent, MAX_HOST_AGENT) if row.framework else "",
        tool_call_id=audit.sanitize_text(row.tool_call_id, MAX_TOOL_CALL_ID)[:MAX_TOOL_CALL_ID])


def to_verdict(verdict: Mapping[str, object]) -> models.Verdict:
    """The public record of a guard verdict. A decision word the contract does not know is a block: a verdict
    nobody can read is not one to let a call through on (the security review)."""
    decision, overridden = _DECISIONS.get(str(verdict.get("decision") or ""), ("block", False))
    blocked = {str(ident) for ident in verdict.get("blocked") or ()}
    from .. import audit
    rows = [audit.FindingRow.of(row) for row in verdict.get("findings") or () if isinstance(row, Mapping)]
    findings = tuple(to_finding(row, blocking=row.identifier in blocked) for row in rows)
    return models.Verdict(decision=decision, checked=True, reason=findings[0].title if findings else "",
                          message=str(verdict.get("message") or ""), findings=findings, overridden=overridden)


__all__ = ["MAX_EVIDENCE", "MAX_FIELD", "MAX_FIELDS", "MAX_MATCHED", "MAX_TOOL_CALL_ID", "PERSONS_PROMPT", "agent_view", "to_finding", "to_verdict"]
