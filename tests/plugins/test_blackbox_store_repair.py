"""A damaged graph store is said plainly, and one action rebuilds it (FIX-0563).

After a full disk the node's store never opened again: the node restarted for good, package checks
against the graph were off, and health said "starting" or "unreachable" with advice (Stop and
Start) that changed nothing. Founder decision 2026-11-30: tell the person and let them rebuild —
nothing is rebuilt by itself, and the damaged copy is set aside, never deleted.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox.kernel import health
from plugins.blackbox.sync import managed_node, node_service, store_repair

# The lines the node wrote on the test machine after its disk filled (daemon.log).
OPENED = "[2026-11-30T12:40:01.000Z] [oxigraph] Listening for requests at http://127.0.0.1:7879\n"
CORRUPT = ("[2026-11-30T13:43:02.000Z] [oxigraph] Corruption: Column family inconsistency: SST file contains data "
           "beyond the point of corruption in CF default. WAL recovery stopped at corruption point, but SST files "
           "contain newer data.\n[2026-11-30T13:43:02.100Z] [STORE] failed to start managed Oxigraph server\n")


@pytest.fixture
def dkg_home(tmp_path):
    home = tmp_path / ".dkg"
    (home / store_repair.STORE_FOLDER).mkdir(parents=True)
    (home / store_repair.STORE_FOLDER / "000123.sst").write_bytes(b"x" * 1000)
    return home


@pytest.mark.parametrize("log, damaged", [
    (OPENED + CORRUPT, True),                       # its last start failed on a damaged store
    (CORRUPT + OPENED, False),                      # it opened since: not damaged
    (OPENED, False),
    ("", False),
])
def test_a_store_is_damaged_when_its_last_start_failed_on_corruption(dkg_home, log, damaged):
    (dkg_home / "daemon.log").write_text(log, encoding="utf-8")
    why = store_repair.damage(dkg_home)
    assert bool(why) is damaged
    if damaged:
        assert why.startswith("Corruption: Column family inconsistency")


def test_health_says_the_store_is_damaged_and_names_the_rebuild_not_starting():
    inputs = health.HealthInputs(node_reachable=False, ruleset_age_s=10.0, sync_interval_s=3600.0, rule_count=5,
                                 node_installed=True, node_starting=True, store_damage="Corruption: Column family")
    items = health.operator_health(inputs)
    damaged = [item for item in items if item.key == "store-damaged"]
    assert damaged and "blackbox sync --rebuild-store" in damaged[0].what_to_do
    assert not [item for item in items if "starting" in item.message or "stale" in item.message]


def _node(monkeypatch, dkg_home):
    restarted = []
    monkeypatch.setattr(managed_node, "_daemon_pid", lambda cfg: None)
    monkeypatch.setattr(managed_node, "_restart_managed_dkg", lambda cfg: restarted.append(cfg))
    monkeypatch.setattr(node_service, "registered", lambda cfg: None)
    return SimpleNamespace(dkg_home=str(dkg_home), dkg_bin="/x/dkg"), restarted


def test_rebuild_sets_the_damaged_store_aside_and_starts_the_node_empty(dkg_home, monkeypatch):
    (dkg_home / "daemon.log").write_text(OPENED + CORRUPT, encoding="utf-8")
    cfg, restarted = _node(monkeypatch, dkg_home)
    said = store_repair.rebuild(cfg)
    aside = [p for p in dkg_home.iterdir() if p.name.startswith(store_repair.STORE_FOLDER + ".damaged-")]
    assert len(aside) == 1 and (aside[0] / "000123.sst").exists()         # kept, never deleted
    assert not (dkg_home / store_repair.STORE_FOLDER).exists() and restarted == [cfg]
    assert str(aside[0]) in said


def test_rebuild_refuses_a_store_that_is_not_damaged(dkg_home, monkeypatch):
    (dkg_home / "daemon.log").write_text(CORRUPT + OPENED, encoding="utf-8")
    cfg, restarted = _node(monkeypatch, dkg_home)
    with pytest.raises(RuntimeError, match="not damaged"):
        store_repair.rebuild(cfg)
    assert (dkg_home / store_repair.STORE_FOLDER).exists() and restarted == []


def test_a_rebuilt_store_has_its_verified_assets_fingerprinted_afresh(dkg_home, monkeypatch, tmp_path):
    """Review G1 (2026-12-12): the rebuilt copy is a new download, so the fingerprints saved from the old
    one are forgotten (``ruleset.live.asset_integrity``) — never compared with the new content."""
    from plugins.blackbox.ruleset.live import asset_integrity
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    (dkg_home / "daemon.log").write_text(OPENED + CORRUPT, encoding="utf-8")
    cfg, restarted = _node(monkeypatch, dkg_home)
    assert asset_integrity.reset_at() == 0.0
    store_repair.rebuild(cfg)
    assert restarted and asset_integrity.reset_at() > 0.0
