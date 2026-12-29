"""What the verified threat graph says about one rule, by its identifier.

``threats.rule``: the findings screen's "From the threat graph" section (DEC-324).

Usage::

    threat_rules.rule(engine.wiring, "ioc:url:https://evil.example/x")   # -> models.ThreatRule, or None when unknown

It reads what the dashboard's ``GET /api/threat?tier=public`` reads, through the ruleset's entry: with the direct
graph backend ``ruleset.graph_lookup`` (a read that fails raises :class:`LookupError`: could not tell, never "no such
rule"), else ``ruleset.rule_detail`` — the compiled rule, then the node's point lookup of its subject when the node
answers. :func:`to_rule` maps that answer onto the record: graph text is untrusted, so each text loses its control
characters and is capped, each list is capped, and the rule's ``pattern`` (and its source text) has no field.

The community tier's entry for the same identifier (``ruleset.peek(cfg).community``, what the old community detail
reads) becomes the record's ``community`` facts (:func:`standing`), and a rule only the community lists is read as a
community rule (the desktop Graph page's rule panel, DEC-298). Report text is other people's: the same stripping and
caps apply, and a report's pattern has no field either.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping, Optional

from . import models

#: The longest identifier asked about (the threat lookup's own cap: ``ruleset.lookup_value`` reads no more).
MAX_RULE_ID_CHARS = 2048
#: The longest short fact (a kind, a package, a version, a tool), description, and reference or source kept.
MAX_FACT_CHARS, MAX_DESCRIPTION_CHARS, MAX_LINK_CHARS = 300, 4000, 2048
#: The most references and sources one rule carries.
MAX_REFERENCES, MAX_SOURCES = 50, 20
#: A graph page's caps: the most rows one page carries (the dashboard's own page allows far more; v1 pages), and the
#: longest search word, category and ecosystem asked for (the dashboard's /api/graph caps).
MAX_PAGE_ROWS, MAX_SEARCH_CHARS, MAX_CATEGORY_CHARS, MAX_ECOSYSTEM_CHARS = 500, 200, 40, 80
#: The tiers a graph page reads.
PAGE_TIERS = ("public", "community")
#: The longest community stage word and stage reason kept.
MAX_STAGE_CHARS, MAX_STAGE_REASON_CHARS = 32, 300

#: Each short fact of the record and the keys it is read from: the node's (``ruleset.one_rule.DETAIL_FIELDS``)
#: first, then the compiled rule's own spelling.
_FACTS: dict[str, tuple[str, ...]] = {
    "kind": ("kind",),
    "ecosystem": ("ecosystem",),
    "package": ("package", "packageName"),
    "version": ("version", "packageVersion"),
    "fixed_version": ("fixed_version",),
    "owasp": ("owasp",),
    "tool": ("tool", "toolName"),
    "arg_shape": ("arg_shape", "argShape"),
    "ioc_type": ("ioc_type", "iocType"),
    "source_id": ("sourceId",),
    "skill": ("skill", "skillName"),
    "skill_version": ("skill_version", "skillVersion"),
    "danger_shape": ("danger_shape", "dangerShape"),
    "contributor": ("contributor",),
    "modified": ("modified",),
    "name": ("name",),
    "severity": ("severity",),
    "advisory_id": ("advisory_id", "advisoryId"),
}


def rule(wiring: Any, identifier: str) -> Optional[models.ThreatRule]:
    """The verified rule *identifier* through *wiring* (``engine.Wiring``: the settings, the node's client and its
    probe); None when the graph does not list it."""
    from .. import ruleset
    from ..kernel import config, constants
    from ..kernel.dkg_client import DkgError
    cfg = wiring.config()
    compiled = ruleset.peek(cfg)
    community = (getattr(compiled, "community", None) or {}).get(identifier)
    if config.reads_graph_directly(cfg):
        try:
            found = ruleset.graph_lookup(cfg, identifier)
        except DkgError as exc:
            raise LookupError(str(exc) or "the threat graph could not be asked") from exc
    else:
        # Skip the point lookup on a node that is not answering, so a rule read never hangs on a dead node.
        detail = ruleset.rule_detail(compiled, lambda: wiring.graph_client(cfg) if wiring.node_reachable(cfg) else None,
                                     identifier, "public", view=constants.VIEW_VERIFIABLE_MEMORY,
                                     where=lambda _client: (cfg.context_graph_id, None))
        found = detail if detail.get("found") else None
    if found is not None:
        return replace(to_rule(identifier, found), community=standing(community))
    if isinstance(community, Mapping):
        return replace(to_rule(identifier, community), tier="community", community=standing(community))
    return None


def standing(entry: object) -> Optional[models.CommunityStanding]:
    """The community tier's *entry* (``ruleset``'s community rule: ``stage``, ``stageReason``, ``enforcement``,
    ``reporterCount``, ``firstSeen``, ``lastSeen``) as the record's community facts; None for no entry."""
    if not isinstance(entry, Mapping):
        return None
    def seen(key: str) -> Optional[float]:
        value = entry.get(key)
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else None
    reporters = entry.get("reporterCount")
    return models.CommunityStanding(
        stage=_text(entry.get("stage"), MAX_STAGE_CHARS), stage_reason=_text(entry.get("stageReason"), MAX_STAGE_REASON_CHARS),
        enforcement=_text(entry.get("enforcement"), MAX_STAGE_CHARS),
        reporters=reporters if isinstance(reporters, int) and not isinstance(reporters, bool) and reporters > 0 else 0,
        first_seen=seen("firstSeen"), last_seen=seen("lastSeen"))


def _text(value: object, cap: int) -> str:
    from ..kernel import display_safety
    return display_safety.strip_controls(value)[:cap] if isinstance(value, (str, int, float)) else ""


def _texts(values: object, most: int) -> tuple[str, ...]:
    kept = (_text(value, MAX_LINK_CHARS) for value in (values if isinstance(values, (list, tuple)) else ()))
    return tuple(value for value in kept if value)[:most]


def _fact(found: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    return next((text for text in (_text(found.get(key), MAX_FACT_CHARS) for key in keys) if text), "")


def to_rule(identifier: str, found: Mapping[str, Any]) -> models.ThreatRule:
    """*found* (the ruleset's detail of *identifier*, or a direct lookup's rule) as the public record. ``category`` is
    the identifier's own kind of rule: a compiled file-access rule's ``category`` is its file category."""
    from ..kernel import threat_ids
    category = threat_ids.category_for(identifier)
    file_category = _fact(found, ("file_category",))
    if not file_category and category == "fileaccess" and found.get("category") != category:
        file_category = _text(found.get("category"), MAX_FACT_CHARS)
    return models.ThreatRule(
        identifier=_text(identifier, MAX_RULE_ID_CHARS), category=category, file_category=file_category,
        description=_text(found.get("description"), MAX_DESCRIPTION_CHARS),
        references=_texts(found.get("references"), MAX_REFERENCES), sources=_texts(found.get("sources"), MAX_SOURCES),
        **{name: _fact(found, keys) for name, keys in _FACTS.items()})


def browse(wiring: Any, tier: str, *, limit: int, offset: int, search: str = "", category: str = "",
           ecosystem: str = "") -> models.GraphPage:
    """One page of *tier* (``public`` | ``community``), as the dashboard's ``/api/graph`` builds it: the direct graph
    backend's public page (``ruleset.graph_page``; a read that fails raises :class:`LookupError`: could not tell,
    never an empty page), else ``ruleset.browse_page.browse`` over the compiled ruleset. The caller checks the caps."""
    from .. import ruleset
    from ..kernel import config
    from ..kernel.dkg_client import DkgError
    cfg = wiring.config()
    if tier == "public" and config.reads_graph_directly(cfg):
        try:
            found = ruleset.graph_page(cfg, limit=limit, offset=offset, q=search, category=category, ecosystem=ecosystem)
        except DkgError as exc:
            raise LookupError(str(exc) or "the threat graph could not be asked") from exc
    else:
        found = ruleset.browse_page.browse(ruleset.peek(cfg), tier, limit=limit, offset=offset, q=search,
                                           category=category, ecosystem=ecosystem)
    return to_page(tier, found, offset=offset, limit=limit)


def to_page(tier: str, found: Mapping[str, Any], *, offset: int, limit: int) -> models.GraphPage:
    """A graph page dict (``threats``, ``total``, ``partial``, ``category_totals``, ``ecosystem_totals``,
    ``live_unavailable``, ``total_capped``) as the public record; every text stripped and capped, no pattern."""
    def counts(totals: object) -> tuple[models.GraphCount, ...]:
        pairs = totals.items() if isinstance(totals, Mapping) else ()
        return tuple(models.GraphCount(name=_text(name, MAX_FACT_CHARS), count=value) for name, value in pairs
                     if isinstance(value, int) and not isinstance(value, bool))
    rows = tuple(_row(item) for item in (found.get("threats") or [])[:limit] if isinstance(item, Mapping))
    total = found.get("total")
    return models.GraphPage(tier=tier, total=total if isinstance(total, int) else len(rows), partial=bool(found.get("partial")),
                            offset=offset, limit=limit, rows=rows, category_totals=counts(found.get("category_totals")),
                            ecosystem_totals=counts(found.get("ecosystem_totals")),
                            live_unavailable=_text(found.get("live_unavailable"), MAX_STAGE_REASON_CHARS),
                            total_capped=found.get("total_capped") is True)


def _row(item: Mapping[str, Any]) -> models.GraphRow:
    reporters = item.get("reporterCount")
    return models.GraphRow(identifier=_text(item.get("identifier"), MAX_RULE_ID_CHARS), category=_text(item.get("category"), 40),
                           severity=_text(item.get("severity"), 16), name=_text(item.get("name"), MAX_FACT_CHARS),
                           stage=_text(item.get("stage"), MAX_STAGE_CHARS),
                           stage_reason=_text(item.get("stageReason"), MAX_STAGE_REASON_CHARS),
                           enforcement=_text(item.get("enforcement"), MAX_STAGE_CHARS),
                           reporter_count=reporters if isinstance(reporters, int) and not isinstance(reporters, bool) else 0)


__all__ = ["MAX_CATEGORY_CHARS", "MAX_ECOSYSTEM_CHARS", "MAX_PAGE_ROWS", "MAX_RULE_ID_CHARS", "MAX_SEARCH_CHARS", "PAGE_TIERS",
           "browse", "rule", "standing", "to_page", "to_rule"]
