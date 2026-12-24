"""A v1 Finding from one of Blackbox's own local checks says tier "local", never "community" (BB-127, DEC-315).

Reported by the companion app: ``engine.verdicts.to_finding`` mapped every finding source it did not name to the tier
"community", so a keychain or secret finding (``source="secret"``), the engine's and the root helper's own refusals
(``"engine"``, ``"helper"``) and the model review's advisory (``"llm"``) read as matches from the shared,
untrusted community pool. Contracts:
- secret, engine, helper and llm are the tier "local" (a built-in check of this machine: never shared, never from a
  graph); a source the contract does not name is "local" too, never "community";
- the graph tiers keep their names: "public" is "verified", "community" stays "community"; "heuristic" and
  "custom" are themselves;
- the SDK's models carry the new tier (the generated contract is checked by its own drift test).
Red on f0683aa284.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import audit
from plugins.blackbox.engine import verdicts
from plugins.blackbox.engine.models.records import TIERS


def _tier(source: str) -> str:
    row = audit.FindingRow.of({"identifier": "fileaccess:terminal:x", "category": "fileaccess", "severity": "high",
                               "title": "t", "source": source})
    return verdicts.to_finding(row).tier


@pytest.mark.parametrize("source", ["secret", "engine", "helper", "llm", "a-source-added-later"])
def test_a_local_check_is_the_tier_local(source):
    assert _tier(source) == "local"


@pytest.mark.parametrize(("source", "tier"), [("public", "verified"), ("community", "community"),
                                              ("heuristic", "heuristic"), ("custom", "custom")])
def test_the_graph_and_rule_tiers_keep_their_names(source, tier):
    assert _tier(source) == tier


def test_the_contract_names_the_tier():
    assert "local" in TIERS
