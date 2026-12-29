"""The dashboard's graph pages: one threat's detail (``/api/threat``).

The browse page itself (``/api/graph``: the entries, the balanced front page, the page dict and its totals) is
``ruleset.browse_page``'s, the one v1's ``threats.browse`` serves too.

* :func:`verified_profile` — what this node's own verified copy says a community threat is (the rule behind an
  identifier is ``ruleset.rule_for``).
* :func:`community_threat` — a sanitized threat detail from the aggregated community store.
"""

from __future__ import annotations

from typing import Any

from .. import ruleset
from ..ruleset import browse_page


def verified_profile(rs: Any, identifier: str) -> dict[str, Any]:
    """What this node's OWN verified copy says a community threat is (threat profiles):
    its name, description, kind and — for an injection — the pattern text. A community
    report only names the threat; the reader supplies the rest from data it already
    trusts, so nothing describing it ever has to travel. Empty when the verified graph
    does not list the identifier."""
    try:
        rule = ruleset.rule_for(rs, "public", identifier)
    except Exception:   # fail open: a down store means "no verified description", never an error
        rule = {}
    if not rule:
        return {}
    out = {"verified": True}
    for key in ("name", "description", "kind"):
        if rule.get(key):
            out[key] = str(rule[key])
    if rule.get("pattern_src"):
        out["pattern"] = str(rule["pattern_src"])
    return out


def community_threat(rs: Any, identifier: str) -> dict[str, Any]:
    """Shape a sanitized threat detail from the aggregated community store."""
    rule = (getattr(rs, "community", {}) or {}).get(identifier)
    if not rule:
        return {"identifier": browse_page.safe_identifier(identifier), "tier": "community", "found": False}
    detail = {browse_page.safe_text(k, 64): (browse_page.safe_text(v) if isinstance(v, str) else v) for k, v in rule.items()}
    detail.update({
        "identifier": browse_page.safe_identifier(identifier), "tier": "community", "found": True,
        "reporters": int(rule.get("reporterCount") or 0), **verified_profile(rs, identifier),
    })
    return detail
