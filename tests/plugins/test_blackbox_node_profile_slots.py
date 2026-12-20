"""The node's sync profile carries the machine's sync slots in every sync mode (BB-041).

Live round 7 (4 GB Linux machine, default install): the installer sized the node at 2
transfers with a queue of 4 (DEC-124), but the profile written before the node's service
started (``blackbox sync --node-profile-only``) came from the snapshot-mode branch of
``node_sync_settings``, which returns the full-size table (10 / 20) before the slots are
applied. snapshot_sync is on by default, so every default install below 7 GiB ran 10 / 20.
Regression guard for FIX-0847.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel.config import BlackboxConfig
from plugins.blackbox.kernel.snapshot_config import SnapshotSyncConfig
from plugins.blackbox.sync import node_profile
from plugins.blackbox.sync import process_limits as LIMITS

SNAPSHOT = SnapshotSyncConfig(on_chain_id="0xowner/snapshot-graph", trusted_core_peers=("peer-a",))


def _slots(settings: dict[str, str]) -> tuple[str, str]:
    return settings["DKG_SYNC_GLOBAL_MAX_INFLIGHT"], settings["DKG_SYNC_GLOBAL_QUEUE_LIMIT"]


@pytest.mark.parametrize("memory_mb", [3915, 6144])
def test_a_small_machine_in_snapshot_mode_keeps_its_two_sync_slots(memory_mb, monkeypatch):
    monkeypatch.setattr(LIMITS, "effective_memory_mb", lambda: memory_mb)
    cfg = BlackboxConfig(context_graph_id="0xowner/snapshot-graph", snapshot_sync=SNAPSHOT)

    assert _slots(node_profile.node_sync_settings(cfg)) == ("2", "4")


def test_an_8_gb_machine_in_snapshot_mode_keeps_the_nodes_own_slots(monkeypatch):
    monkeypatch.setattr(LIMITS, "effective_memory_mb", lambda: 8192)
    cfg = BlackboxConfig(context_graph_id="0xowner/snapshot-graph", snapshot_sync=SNAPSHOT)

    assert _slots(node_profile.node_sync_settings(cfg)) == ("10", "20")
