"""The graph browse page: how a tier's threats become one page (moved from the dashboard as is).

The dashboard's ``GET /api/graph`` and v1's ``threats.browse`` build the same page from the same code:

* :func:`browse` — one page of the ``public`` or ``community`` tier: filtered by category, ecosystem and a search
  word, the front page balanced across categories, the public tier's live dependency / IOC tiers after its
  compiled entries, and totals for the WHOLE filtered result.
* :func:`graph_tier_item` — one threat as a page carries it (the category always from the identifier; a community
  item's strings sanitized and its stage fields kept); :func:`safe_text` / :func:`safe_identifier` — THE
  sanitization of graph- and community-derived text (LES-001/002).
* :func:`tier_response`, :func:`public_tier_response`, :func:`page_response` — the page dict.
"""

from __future__ import annotations

from typing import Any, Mapping

from ...kernel import display_safety, threat_ids

#: The ingest cap on an identifier (community.report_schema.MAX_IDENTIFIER_CHARS): the kernel's one definition.
MAX_IDENTIFIER_CHARS = display_safety.IDENTIFIER_CHARS


def safe_text(value: Any, limit: int = 256) -> str:
    """Sanitize a community/graph-derived string for any client payload.

    THE one sanitization for the dashboard's JSON (LES-001/002), delegating to
    ``kernel.display_safety.web_safe``: control and format characters
    stripped, length clamped, indicators defanged (``hxxp``, ``[.]``) and shown
    in both IDN forms. NOT HTML-escaped: the page escapes exactly once when it
    inserts text (R8 / KI-191 — escaping here as well produced the
    double-escaped ``&amp;lt;`` seen on the benches and literal entities in
    text nodes). Every community-authored value served by any endpoint passes
    through here.
    """
    return display_safety.web_safe(value, limit)


def safe_identifier(value: Any) -> str:
    """A threat identifier as a client payload carries it: control and format
    characters stripped and the length clamped, otherwise VERBATIM. An
    identifier is a token the page hands back (`blackbox report dispute
    <identifier>`, lookups against this node's own rows), so it is never
    defanged or annotated the way free text is — ingest already refuses
    identifiers that are not a clean single token (§07)."""
    return display_safety.strip_controls(value)[:MAX_IDENTIFIER_CHARS]


def graph_tier_item(item: Mapping[str, Any], *, community: bool) -> dict[str, Any]:
    """One ``/api/graph`` threat as the client payload carries it.

    The category ALWAYS comes from the identifier (``threat_ids.category_for``):
    the page's colour table knows only those names, and a community-store
    entry once reached it as ``dep`` and crashed the community tab (KI-197).
    Community items are attacker-adjacent, so their strings are sanitized, and
    they carry the R3 stage fields the page's leaf nodes show (the endpoint
    used to drop them, KI-198).
    """
    identifier = str(item.get("identifier") or "")
    name = str(item.get("name") or "")
    out: dict[str, Any] = {
        "identifier": safe_identifier(identifier) if community else identifier,
        "category": threat_ids.category_for(identifier),
        "severity": str(item.get("severity") or "info").lower(),
        "name": safe_text(name) if community else name,
    }
    if community:
        out.update({
            "reporterCount": int(item.get("reporterCount") or 0),
            "lastSeen": item.get("lastSeen"),
            "stage": safe_text(item.get("stage"), 16),
            "stageReason": safe_text(item.get("stageReason"), 200),
            "stageSource": safe_text(item.get("stageSource") or "local", 16),   # R3-attest: local | curator
            "enforcement": safe_text(item.get("enforcement"), 16),
            "disputed": safe_text(item.get("disputed"), 4),
            # R5: "no" = the network copies expired and this node keeps the threat locally for a while.
            "networkLive": safe_text(item.get("networkLive") or "yes", 3),
            # threat profiles: what the reports say the threat goes after and what happened (closed words).
            "profile": {key: safe_text(item.get(key), 64) for key in _PROFILE_KEYS if item.get(key)},
        })
    return out


#: The threat-profile fields a community rule carries (community.sighting.vocab), shown as-is.
_PROFILE_KEYS = ("threatGoal", "resourceAtRisk", "attackTechnique", "outcome", "agentAction", "agentTool",
                 "verifiedSubject")


def _graph_entries(rs: Any, source: str) -> list[dict[str, Any]]:
    getter = getattr(rs, "graph_entries", None)
    if callable(getter):
        entries = getter(source) or []
        return entries if isinstance(entries, list) else list(entries)
    return [
        {
            "identifier": rule.get("identifier"),
            "category": category,
            "severity": str(rule.get("severity") or "info").lower(),
            "name": rule.get("name") or "",
            "subject": rule.get("subject") or "",
            "source": source,
        }
        for category, rule in rs.iter_rules()
        if rule.get("source") == source
    ]


def _balanced_graph_entries(
    entries: list[dict[str, Any]], minimum_per_category: int = 24
) -> list[dict[str, Any]]:
    """Front-load a small sample of every populated threat category."""
    category_order = (
        "dependency", "injection", "escalation", "fileaccess",
        "skill", "secret", "ioc", "other",
    )
    buckets: dict[str, list[dict[str, Any]]] = {key: [] for key in category_order}
    for entry in entries:
        key = str(entry.get("category") or "other").lower()
        buckets.setdefault(key, []).append(entry)

    front: list[dict[str, Any]] = []
    skipped: dict[str, int] = {}
    ordered_keys = category_order + tuple(k for k in buckets if k not in category_order)
    for key in ordered_keys:
        skipped[key] = min(len(buckets.get(key, [])), minimum_per_category)
    for index in range(minimum_per_category):
        for key in ordered_keys:
            bucket = buckets.get(key, [])
            if index < len(bucket):
                front.append(bucket[index])

    rest: list[dict[str, Any]] = []
    consumed: dict[str, int] = {}
    for entry in entries:
        key = str(entry.get("category") or "other").lower()
        used = consumed.get(key, 0)
        if used < skipped.get(key, 0):
            consumed[key] = used + 1
            continue
        rest.append(entry)
    return front + rest


def tier_response(tier: str, all_threats: list[dict[str, Any]], offset: int, limit: int) -> dict[str, Any]:
    """One page of *all_threats* (already filtered) with totals for the WHOLE result.

    Counts describe the complete filtered result, never the rendered page, so the
    dashboard can show the real threat magnitude on category / ecosystem hubs
    while progressively loading leaves.
    """
    category_totals: dict[str, int] = {}
    ecosystem_totals: dict[str, int] = {}
    for item in all_threats:
        item_category = str(item.get("category") or "other").lower()
        category_totals[item_category] = category_totals.get(item_category, 0) + 1
        if item_category == "dependency":
            parts = str(item.get("identifier") or "").split(":")
            ecosystem_name = (parts[1] if len(parts) > 1 else "other").lower()
            ecosystem_totals[ecosystem_name] = ecosystem_totals.get(ecosystem_name, 0) + 1
    return {
        "tier": tier,
        "threats": all_threats[offset:offset + limit],
        "total": len(all_threats),
        "category_totals": category_totals,
        "ecosystem_totals": ecosystem_totals,
        "offset": offset,
        "limit": limit,
        "partial": offset + limit < len(all_threats),
    }


def public_tier_response(rs: Any, compiled: list[dict[str, Any]], *, needle: str, category: str, ecosystem: str,
                         offset: int, limit: int) -> dict[str, Any]:
    """The public page: *compiled* entries (small tiers, already filtered and
    shaped) occupy the first positions, the live tiers follow — one window from
    the store for the part of ``[offset, offset+limit)`` past the compiled ones.
    Totals cover both; when the store could not answer, the page says so
    (``live_unavailable``) and the live totals fall back to the scope's counts.
    A ruleset without a live scope answers exactly as before."""
    page = compiled[offset:offset + limit]
    browse = getattr(rs, "live_browse", None)
    live = browse(category=category, ecosystem=ecosystem, needle=needle, offset=max(0, offset - len(compiled)),
                  limit=limit - len(page)) if callable(browse) else None
    if live is None:
        return tier_response("public", compiled, offset, limit)
    response = tier_response("public", compiled, 0, len(compiled))
    response["threats"] = page + [graph_tier_item(entry, community=False) for entry in live.entries]
    for kind, count in live.kind_totals.items():
        response["category_totals"][kind] = response["category_totals"].get(kind, 0) + count
    for name, count in live.ecosystem_totals.items():
        response["ecosystem_totals"][name] = response["ecosystem_totals"].get(name, 0) + count
    response["total"] = len(compiled) + live.total
    response.update(offset=offset, limit=limit, partial=offset + limit < len(compiled) + live.total)
    if not live.known:
        response["live_unavailable"] = live.reason or "the node's store did not answer"
    if live.capped:
        response["total_capped"] = True   # a search stopped counting at the cap: "N or more"
    return response


def page_response(rs: Any, tier: str, threats: list[dict[str, Any]], *, needle: str, category: str, ecosystem: str,
                  offset: int, limit: int) -> dict[str, Any]:
    """The page for *tier*: the public tier gets the live dependency / IOC tiers
    after its compiled entries; the community tier is its filtered list alone."""
    if tier == "public":
        return public_tier_response(rs, threats, needle=needle, category=category, ecosystem=ecosystem,
                                    offset=offset, limit=limit)
    return tier_response(tier, threats, offset, limit)


def browse(rs: Any, tier: str, *, limit: int, offset: int, q: str = "", category: str = "", ecosystem: str = "") -> dict[str, Any]:
    """One page of *tier* (``public`` | ``community``) from *rs* (``ruleset.peek(cfg)``): filtered by *category*,
    *ecosystem* and the search word *q*, ``[offset, offset+limit)``, with totals for the whole filtered result."""
    # One shaping function: category from the identifier, community
    # strings sanitized, R3 stage fields carried (KI-197 / KI-198).
    all_threats = [graph_tier_item(item, community=tier == "community") for item in _graph_entries(rs, tier)]
    needle = str(q or "").strip().casefold()
    wanted_category = str(category or "").strip().casefold()
    wanted_ecosystem = str(ecosystem or "").strip().casefold()
    if wanted_category:
        all_threats = [
            item for item in all_threats
            if str(item.get("category") or "other").casefold() == wanted_category
        ]
    if wanted_ecosystem:
        all_threats = [
            item for item in all_threats
            if (str(item.get("identifier") or "").split(":")[1:2] or [""])[0].casefold()
            == wanted_ecosystem
        ]
    if needle:
        all_threats = [
            item for item in all_threats
            if needle in " ".join(
                str(item.get(key) or "")
                for key in ("identifier", "name", "category", "severity")
            ).casefold()
        ]
    elif not wanted_category and not wanted_ecosystem:
        all_threats = _balanced_graph_entries(all_threats)
    return page_response(rs, tier, all_threats, needle=needle, category=wanted_category, ecosystem=wanted_ecosystem, offset=offset, limit=limit)


__all__ = ["MAX_IDENTIFIER_CHARS", "browse", "graph_tier_item", "page_response", "public_tier_response", "safe_identifier",
           "safe_text", "tier_response"]
