"""File Shield's and Network Shield's rows: each attack row has the outcome its shield's page claims.

Driven through the REAL pre-execution hook, as described in ``test_blackbox_trader_shield_attacks.py``; the
setup is shared in ``_trader_attack_support.py`` (``OUTCOME_PARTS["files_network"]`` names the rows of this file).
"""

from __future__ import annotations

import pytest

from _trader_attack_support import _scenario_setting, outcome_ids, outcome_rows
from _trader_attack_support import shield   # the fixture, used by name
from plugins.blackbox.guard import hooks

ROWS = outcome_rows("files_network")


@pytest.mark.parametrize("attack", ROWS, ids=outcome_ids(ROWS))
def test_each_attack_has_the_outcome_the_page_claims(shield, attack, monkeypatch):  # health: allow F811 -- pytest injects the imported fixture by parameter name
    fill, findings = shield
    _scenario_setting(attack, monkeypatch)
    result = hooks.on_pre_tool_call(tool_name=attack["tool"], args=fill(attack["args"]), session_id="matrix")
    outcome = "blocked" if result and result.get("action") == "block" else ("flagged" if findings else "missed")
    expected = "missed" if attack["outcome"] == "allowed" else attack["outcome"]   # allowed: nothing raised, by design
    assert outcome == expected, [f.identifier for f in findings]
