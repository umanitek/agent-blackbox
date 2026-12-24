"""Every registered shield's attack table (``shields/<id>/attacks.json``) stays true.

The page's table and what each row DOES are two files joined by row id: a shield ships the
table (title, how, outcome, targets, evidence); the tool calls live beside this test in
``<id>_shield_attack_scenarios.json`` (``_trader_attack_table``) — attack commands are test
data, and a plugin that ships them reads as an attack to Hermes's install scanner.

A shield's page shows people which attacks are blocked, flagged or left alone. That table is
the single source: every ``proof: "test"`` row is driven here through the REAL pre-execution
hook and must give exactly the outcome the page claims. The setup is DERIVED from the packs,
never typed: every ``supported`` pack is chosen, one store per supported pack is laid out
from its manifest inside a temporary HOME (a Chromium store per browser-extension pack, the
place of a desktop-app pack, a key file plus its pointer config for a cli-key-file pack),
and Blackbox runs in block mode at the table's ``tested_severity`` (the local rules only).
``proof: "bench"`` rows need the verified threat graph or live OSV and are proven on a bench
node (the run is stamped in ``bench_run``). Placeholders are filled with values made at test
time — no secret-shaped literal lives in the repo (LES-022).
"""

from __future__ import annotations

import importlib
import json
import re
from pathlib import Path

import pytest

from _trader_attack_support import (EVIDENCE, LOCAL, OUTCOME_PARTS, OUTCOMES, SETUPS, SHIELD_IDS, TABLES, _served,
                                    _supported, FOLDER_GROUP, ROOT_ROW_PREFIX, outcome_rows)
from _trader_attack_table import ATTACKS, SCENARIO_FIELDS
from plugins.blackbox import shields

# Each attack row is driven through the real hook in test_blackbox_shield_attack_outcomes_<part>.py, and each
# browser root in test_blackbox_trader_shield_browser_roots*.py; the shared setup is _trader_attack_support.py.


def test_every_attack_row_is_driven_in_exactly_one_part():
    """The split keeps every row: a row of a new group or a new shield, in no part or in two, turns this red."""
    parts = {f"{attack['shield']}-{attack['id']}": [name for name, member in OUTCOME_PARTS.items() if member(attack)]
             for attack in LOCAL}
    assert {row: names for row, names in parts.items() if len(names) != 1} == {}
    assert len(parts) == len(LOCAL)


#: Each part's rows are driven by the file of this name (``OUTCOME_FILE.format(part=…)``).
OUTCOME_FILE = "test_blackbox_shield_attack_outcomes_{part}"


def test_every_outcome_part_has_a_file_that_drives_it():
    """A part of OUTCOME_PARTS with no file of its own leaves its rows silently untested, and a file with
    no part drives nothing: each part's file exists, and the rows it drives are exactly that part's."""
    here = Path(__file__).parent
    files = {path.stem for path in here.glob(OUTCOME_FILE.format(part="*") + ".py")}
    assert files == {OUTCOME_FILE.format(part=part) for part in OUTCOME_PARTS}
    for part in OUTCOME_PARTS:
        module = importlib.import_module(OUTCOME_FILE.format(part=part))
        assert module.ROWS == outcome_rows(part) and module.ROWS, part
        assert callable(module.test_each_attack_has_the_outcome_the_page_claims), part


def test_every_registered_shield_has_a_table_scenarios_and_a_setup():
    assert set(TABLES) == set(SHIELD_IDS) and set(SETUPS) >= set(SHIELD_IDS)


def test_trader_drives_seventy_rows():
    # The count moves only with a row added or removed: say so in the commit.
    assert sum(1 for attack in ATTACKS if attack["proof"] == "test") == 76   # +6 on 2026-10-16: one vault row per newly supported wallet


# ------------------------------------------------------------------ the table itself


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_the_table_is_well_formed(shield_id):
    table = TABLES[shield_id].table
    groups = {group["id"] for group in table["groups"]}
    ids = [attack["id"] for attack in table["attacks"]]
    assert len(ids) == len(set(ids))
    for attack in TABLES[shield_id].attacks:
        assert attack["group"] in groups and attack["outcome"] in OUTCOMES and attack["proof"] in ("test", "bench")
        assert attack["title"] and attack["how"] and attack["args"]
    assert table.get("bench_run") and table.get("tested_severity")


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_row_has_exactly_one_scenario_and_ships_none(shield_id):
    shipped = json.loads(shields.get(shield_id).attacks.read_text(encoding="utf-8"))
    assert set(TABLES[shield_id].scenarios) == {attack["id"] for attack in shipped["attacks"]}
    carried = {attack["id"]: sorted(SCENARIO_FIELDS & set(attack)) for attack in shipped["attacks"]}
    assert {row: fields for row, fields in carried.items() if fields} == {}


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_what_it_was_tested_on_is_composed_never_typed(shield_id):
    shipped = json.loads(shields.get(shield_id).attacks.read_text(encoding="utf-8"))
    assert "systems" not in shipped and "tested_with" not in shipped
    table, supported = TABLES[shield_id].table, _supported(shield_id)
    capabilities = [capability.id for capability in shields.get(shield_id).capabilities]
    assert [system["id"] for system in table["systems"]] == [pack.id for pack in supported] + capabilities
    assert all(pack.name in table["tested_with"] for pack in supported)
    assert table["tested_with"].endswith(f"block mode, block at {table['tested_severity']}")


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_gap_says_what_would_close_it(shield_id):
    for attack in TABLES[shield_id].table["attacks"]:
        if attack["outcome"] == "missed":
            assert attack["group"] == "gap" and attack.get("next"), attack["id"]


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_target_is_a_supported_pack_or_a_capability(shield_id):
    supported = {pack.id for pack in _supported(shield_id)}
    unsupported = {pack.id for pack in shields.loaded_packs(shield_id)} - supported
    capabilities = {capability.id for capability in shields.get(shield_id).capabilities}
    for attack in TABLES[shield_id].table["attacks"]:
        assert attack["targets"], attack["id"]
        assert not set(attack["targets"]) & unsupported, f"{attack['id']} names a pack that is not supported"
        assert set(attack["targets"]) <= supported | capabilities, attack["id"]


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_attack_says_how_it_was_proven(shield_id):
    table = TABLES[shield_id].table
    assert set(table["evidence_levels"]) == set(EVIDENCE)
    for attack in table["attacks"]:
        assert attack["evidence"] and set(attack["evidence"]) <= set(EVIDENCE), attack["id"]
        assert ("tests" in attack["evidence"]) == (attack["proof"] == "test"), attack["id"]   # the suite runs exactly these
        # the full bench run covers every row — except rows added since it, marked until the next run
        assert "bench" in attack["evidence"] or attack.get("bench_pending") is True, attack["id"]


def _blocked_targets(shield_id: str, group: str = "") -> set[str]:
    return {target for attack in TABLES[shield_id].table["attacks"] if attack["outcome"] == "blocked"
            and (not group or attack["group"] == group) for target in attack["targets"]}


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_supported_pack_has_earned_it_with_a_blocked_vault_row(shield_id):
    supported = {pack.id for pack in _supported(shield_id)}
    group = TABLES[shield_id].table.get("pack_group", "vault")   # the group whose rows prove a pack (Trader: vault)
    assert supported <= _blocked_targets(shield_id, group), sorted(supported - _blocked_targets(shield_id, group))


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_capability_that_claims_findings_has_a_blocked_row(shield_id):
    claiming = {capability.id for capability in shields.get(shield_id).capabilities if capability.claims}
    assert claiming <= _blocked_targets(shield_id), sorted(claiming - _blocked_targets(shield_id))


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_every_system_has_something_proven_against_it(shield_id):
    for system in TABLES[shield_id].table["systems"]:
        assert system["id"] in _blocked_targets(shield_id), system["id"]


# ------------------------------------------------------------------ the page


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_the_page_reads_the_table_it_is_tested_against(shield_id):
    page = _served(f"/shields/{shield_id}").text
    assert 'getJSON("attacks.json")' in page and 'id="systems"' in page and "renderProven(t);" in page
    served = _served(f"/shields/{shield_id}/attacks.json").json()
    hand_written = [row for row in served["attacks"] if not row["id"].startswith(ROOT_ROW_PREFIX)]
    groups = [group for group in served["groups"] if group["id"] != FOLDER_GROUP]
    assert {**served, "attacks": hand_written, "groups": groups} == TABLES[shield_id].table


@pytest.mark.parametrize("shield_id", SHIELD_IDS)
def test_the_page_types_no_count_and_no_address_of_its_own(shield_id):
    page = shields.get(shield_id).page.read_text(encoding="utf-8")
    assert not re.search(r"\d+\s+attacks tested", page)
    assert not re.search(r"""["'](/api/|/trader-shield|/wallets/|/shields/)""", page)   # relative, never mounted


def test_the_trader_page_says_which_agents_it_covers():
    lead = shields.get("trader").page.read_text(encoding="utf-8")
    assert "attached to Blackbox through Hermes" in lead and "OpenClaw are not covered" in lead
