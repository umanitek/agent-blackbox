"""What the threat graph says about one rule, by its identifier.

The compiled rule, then the node's point lookup of its subject — moved as is from the dashboard's ``GET /api/threat``,
so the engine's ``threats.rule`` reads the same.

* :func:`compiled_rule` / :func:`rule_for` — the rule behind one identifier in a tier (the live lookup for a public
  ``dep:`` / ``ioc:`` identifier).
* :func:`rule_detail` — the rule's detail as the old route answers it: the compiled rule's fields (never its
  ``pattern`` or ``source``), then every triple of its subject on the node folded in (:data:`DETAIL_FIELDS`), its
  ThreatReports counted as ``reporters``. ``found`` says whether either source knew it. A node that fails the read
  leaves the compiled fields (fail-open: the detail view never errors).

Usage::

    rule_detail(ruleset.peek(cfg), lambda: client if node_answers else None, identifier, "public",
                view=constants.VIEW_VERIFIABLE_MEMORY, where=lambda client: (cfg.context_graph_id, None))
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Optional

from ...kernel import constants, sparql_text, threat_ids
from ...kernel.sparql_text import extract_binding

logger = logging.getLogger(__name__)

_PREFIX = sparql_text.GUARDIAN_PREFIX + " "

#: Predicate IRI -> the field name the detail carries it under: every triple of a threat whose predicate is listed
#: here becomes ``detail[<field>]``. Covers the published ontology (``kernel.constants`` IRIs) and the legacy
#: ``urn:defender:p:*`` predicates older corpus rows still carry.
DETAIL_FIELDS: dict[str, str] = {
    constants.SEVERITY_PRED: "severity",
    constants.KIND_PRED: "kind",
    constants.SCHEMA_NAME_PRED: "name",
    constants.SCHEMA_DESCRIPTION_PRED: "description",
    constants.OWASP_CATEGORY_PRED: "owasp",
    constants.PACKAGE_ECOSYSTEM_PRED: "ecosystem",
    constants.PACKAGE_NAME_PRED: "package",
    constants.PACKAGE_VERSION_PRED: "version",
    constants.FIXED_VERSION_PRED: "fixed_version",
    constants.TOOL_NAME_PRED: "tool",
    constants.ARG_SHAPE_PRED: "arg_shape",
    constants.CATEGORY_PRED: "file_category",
    constants.SKILL_NAME_PRED: "skill",
    constants.SKILL_VERSION_PRED: "skill_version",
    constants.DANGER_SHAPE_PRED: "danger_shape",
    constants.PATTERN_PRED: "pattern",
    constants.CURATED_PRED: "curated",
    constants.SCHEMA_DATE_MODIFIED_PRED: "modified",
    constants.SCHEMA_CONTRIBUTOR_PRED: "contributor",
    "urn:defender:p:severity": "severity",
    "urn:defender:p:kind": "kind",
    "urn:defender:p:pattern": "pattern",
    "urn:defender:p:ecosystem": "ecosystem",
    "urn:defender:p:package": "package",
    "urn:defender:p:version": "version",
    "urn:defender:p:advisoryId": "advisory_id",
    "urn:defender:p:iocType": "ioc_type",
    "urn:defender:p:value": "value",
}

#: Where a tier's point lookup reads, given the node's client: the graph and the agent address its view needs (None
#: for a shared view). WHY a callable: the local tier's graph is the audit package's, which this package may not
#: import, and finding it asks the node — a failure there is the same fail-open read failing.
Where = Callable[[Any], tuple[str, Optional[str]]]


def compiled_rule(rs: Any, tier: str, identifier: str) -> dict[str, Any]:
    """The compiled rule of *tier* with this *identifier*, else its graph entry, else {}."""
    try:
        for _cat, rule in rs.iter_rules():
            if rule.get("source") == tier and rule.get("identifier") == identifier:
                return rule
    except Exception:
        pass
    try:
        getter = getattr(rs, "graph_entries", None)
        entries = (getter(tier) or []) if callable(getter) else []   # the compiled rules were read just above
        return next(item for item in entries if item.get("identifier") == identifier)
    except Exception:
        return {}


def rule_for(rs: Any, tier: str, identifier: str) -> dict[str, Any]:
    """:func:`compiled_rule`, then — for a public ``dep:`` / ``ioc:`` identifier —
    the live lookup, which carries the rule's subject for the detail read."""
    found = compiled_rule(rs, tier, identifier)
    if found or tier != "public":
        return found
    return _live_rule(rs, identifier) or {}


def _live_rule(rs: Any, identifier: str) -> Optional[dict[str, Any]]:
    parsed = threat_ids.parse_dependency_identifier(identifier)
    if parsed is not None and callable(getattr(rs, "dependency_rules", None)):
        return next((rule for rule in rs.dependency_rules([parsed]).rules.values()
                     if rule.get("identifier") == identifier), None)
    if identifier.startswith("ioc:") and callable(getattr(rs, "ioc_rules", None)):
        return rs.ioc_rules([identifier]).rules.get(identifier)
    return None


def rule_detail(rs: Any, node: Callable[[], Any], identifier: str, tier: str, *, view: str,
                where: Where) -> dict[str, Any]:
    """The detail of *identifier* in *tier* (module doc). *node* gives the node's client, or None when it is not
    answering (the node is then skipped); it is called inside the fail-open read, as the old route built its client."""
    detail: dict[str, Any] = {
        "identifier": identifier,
        "tier": tier,
        "category": threat_ids.category_for(identifier),
        "sources": [],
        "references": [],
        "found": False,
    }
    cached_rule = rule_for(rs, tier, identifier)
    if cached_rule:
        detail.update({
            key: value
            for key, value in cached_rule.items()
            if key not in {"pattern", "source"} and value is not None and value != ""
        })
        detail["found"] = True
    try:
        client = node()
        rows = _point_lookup(client, cached_rule, identifier, view, where) if client is not None else []
        _fold(detail, rows)
    except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        logger.debug("blackbox: threat detail query failed: %s", exc)
    return detail


def _point_lookup(client: Any, cached_rule: dict[str, Any], identifier: str, view: str, where: Where) -> list[Any]:
    """Every triple of the threat and its ThreatReports: they share g:identifier, so one point-lookup returns both
    and :func:`_fold` separates them. Far cheaper than a SPARQL FILTER NOT EXISTS (~3x slower, re-scans the view per
    row) and folds the reporter count into the same round-trip."""
    subject = sparql_text.sparql_iri(cached_rule.get("subject"))   # "" when it cannot be written as <iri>
    if subject:
        lookup = f"SELECT ?t ?p ?o WHERE {{ VALUES ?t {{ {subject} }} ?t ?p ?o }}"
    else:
        lit = sparql_text.sparql_string_literal(identifier)   # the kernel's one escaper: quotes, backslashes, newlines
        lookup = _PREFIX + f'SELECT ?t ?p ?o WHERE {{ ?t g:identifier {lit} . ?t ?p ?o }}'
    graph, agent_address = where(client)
    return client.query(lookup, graph, view=view, agent_address=agent_address)


def _fold(detail: dict[str, Any], rows: list[Any]) -> None:
    """Fold the point lookup's *rows* into *detail*: the threat's own triples, its reports' reporters counted."""
    subjects: dict[str, list[Any]] = {}
    for row in rows:
        subjects.setdefault(extract_binding(row.get("t")), []).append(
            (extract_binding(row.get("p")), extract_binding(row.get("o")))
        )
    reporters = set()
    for pairs in subjects.values():
        types = {obj for (pred, obj) in pairs if pred == constants.RDF_TYPE}
        if constants.REPORT_TYPE_IRI in types:  # a sighting, not the threat
            for pred, obj in pairs:
                if pred == constants.REPORTER_PRED and obj:
                    reporters.add(obj)
                elif pred == constants.FRAMEWORK_PRED and obj:
                    detail.setdefault("framework", obj)
            continue
        if constants.FALSE_POSITIVE_TYPE_IRI in types:
            continue
        detail["found"] = True  # the threat asset itself
        _fold_threat(detail, pairs)
    detail["reporters"] = len(reporters)


def _fold_threat(detail: dict[str, Any], pairs: list[Any]) -> None:
    for pred, obj in pairs:
        if pred in {constants.REFERENCE_PRED, "http://schema.org/citation"}:
            if obj and obj not in detail["references"]:
                detail["references"].append(obj)
        elif pred in {constants.SOURCE_PRED, "urn:defender:p:source"}:
            if obj and obj not in detail["sources"]:
                detail["sources"].append(obj)
        elif pred == "urn:defender:p:contributor":
            detail["contributor"] = obj
        elif pred in DETAIL_FIELDS:
            detail[DETAIL_FIELDS[pred]] = obj


__all__ = ["DETAIL_FIELDS", "Where", "compiled_rule", "rule_detail", "rule_for"]
