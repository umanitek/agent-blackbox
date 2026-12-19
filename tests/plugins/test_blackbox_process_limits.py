"""The DKG node's process limits (sync/process_limits.py).

The heap-sizing tests moved here from tests/scripts/test_blackbox_dkg_runtime_fingerprint.py
together with the code; the rest pin the recorded limits and that every
Blackbox-driven node restart relaunches with them (PR #21 runtime-safety gap).
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from plugins.blackbox.kernel.config import BlackboxConfig
from plugins.blackbox.sync import managed_node
from plugins.blackbox.sync import process_limits as LIMITS

REPO = Path(__file__).resolve().parents[2]


def test_dkg_heap_uses_smallest_host_or_cgroup_limit():
    gb = 1024**3
    with (
        mock.patch.object(LIMITS, "read_cgroup_memory_limit", return_value=8 * gb),
        mock.patch.object(LIMITS, "read_physical_memory", return_value=48 * gb),
    ):
        assert LIMITS.resolve_dkg_heap_mb() == 4096      # half: the store is a second process on the machine

    with (
        mock.patch.object(LIMITS, "read_cgroup_memory_limit", return_value=None),
        mock.patch.object(LIMITS, "read_physical_memory", return_value=48 * gb),
    ):
        assert LIMITS.resolve_dkg_heap_mb() == 8192


def test_node_options_merge_preserves_flags_and_explicit_heap():
    assert LIMITS.merge_node_options("--enable-source-maps", 8192) == (
        "--enable-source-maps --max-old-space-size=8192"
    )
    assert LIMITS.merge_node_options("--max-old-space-size=12288", 8192) == (
        "--max-old-space-size=12288"
    )
    assert LIMITS.merge_node_options("--max_old_space_size 6144", 8192) == (
        "--max_old_space_size 6144"
    )


# --- the recorded limits and every Blackbox restart (PR #21 runtime-safety gap) ---


def test_recorded_limits_read_back_exactly(tmp_path):
    limits = LIMITS.ProcessLimits(heap_mb=6144, store_queue_limit=256)

    LIMITS.write_process_limits(str(tmp_path), limits)

    assert LIMITS.read_process_limits(str(tmp_path)) == limits


@pytest.mark.parametrize("content", [
    "not json",
    json.dumps({"version": 1, "limits": {"heap_mb": 1, "store_queue_limit": 1, "list_context_graphs_projection": True}}),
    json.dumps({"version": 2, "limits": {"heap_mb": 0, "store_queue_limit": 1}}),
    json.dumps({"version": 2, "limits": {"heap_mb": "4096", "store_queue_limit": 1}}),
    json.dumps({"version": 2, "limits": {"heap_mb": 4096, "store_queue_limit": True}}),
    json.dumps({"version": 2, "limits": {"heap_mb": 4096, "store_queue_limit": 1, "extra": 1}}),
    "{" + " " * 5000 + "}",
])
def test_a_record_that_is_not_exactly_well_formed_is_ignored(tmp_path, content):
    (tmp_path / LIMITS.PROFILE_NAME).write_text(content, encoding="utf-8")

    assert LIMITS.read_process_limits(str(tmp_path)) is None


def test_no_record_reads_as_none(tmp_path):
    assert LIMITS.read_process_limits(str(tmp_path)) is None


def test_an_invalid_record_is_never_written(tmp_path):
    with pytest.raises(LIMITS.ProcessLimitsError):
        LIMITS.write_process_limits(str(tmp_path), LIMITS.ProcessLimits(0, 512))
    assert not (tmp_path / LIMITS.PROFILE_NAME).exists()


def test_defaults_are_the_installers_and_an_explicit_heap_wins():
    with mock.patch.object(LIMITS, "resolve_dkg_heap_mb", return_value=6000):
        assert LIMITS.default_process_limits() == LIMITS.ProcessLimits(6000, 512)
        assert LIMITS.default_process_limits("--enable-source-maps --max-old-space-size=3000").heap_mb == 3000


def test_applied_limits_fill_the_launch_environment():
    env = {"NODE_OPTIONS": "--enable-source-maps"}

    LIMITS.apply_process_limits(env, LIMITS.ProcessLimits(4096, 256))

    assert env["NODE_OPTIONS"] == "--enable-source-maps --max-old-space-size=4096"
    assert env["DKG_STORE_QUEUE_LIMIT"] == "256"


def test_the_running_node_never_gets_the_install_time_projection_switch():
    """With projection on, the node's listing omits the verified graph it is
    subscribed to (10.0.22, bench 2026-10-09) and Blackbox reads "not subscribed"."""
    env = {"DKG_LIST_CONTEXT_GRAPHS_PROJECTION": "1"}   # e.g. inherited from an install-time shell

    LIMITS.apply_process_limits(env, LIMITS.ProcessLimits(4096, 256))

    assert "DKG_LIST_CONTEXT_GRAPHS_PROJECTION" not in env


def test_values_the_environment_already_carries_win():
    env = {"NODE_OPTIONS": "--max-old-space-size=2048", "DKG_STORE_QUEUE_LIMIT": "64"}

    LIMITS.apply_process_limits(env, LIMITS.ProcessLimits(8192, 512))

    assert env == {"NODE_OPTIONS": "--max-old-space-size=2048", "DKG_STORE_QUEUE_LIMIT": "64"}


def _restart_environment(tmp_path, monkeypatch):
    for name in ("NODE_OPTIONS", "DKG_STORE_QUEUE_LIMIT", "DKG_LIST_CONTEXT_GRAPHS_PROJECTION"):
        monkeypatch.delenv(name, raising=False)
    cfg = BlackboxConfig(dkg_home=str(tmp_path), dkg_bin=str(tmp_path / "dkg"))
    return managed_node._dkg_sync_environment(cfg)


def test_a_blackbox_restart_relaunches_the_node_with_its_recorded_limits(tmp_path, monkeypatch):
    LIMITS.write_process_limits(str(tmp_path), LIMITS.ProcessLimits(3000, 256))

    env = _restart_environment(tmp_path, monkeypatch)

    assert "--max-old-space-size=3000" in env["NODE_OPTIONS"]
    assert env["DKG_STORE_QUEUE_LIMIT"] == "256"
    assert "DKG_LIST_CONTEXT_GRAPHS_PROJECTION" not in env


def test_a_node_installed_before_the_record_restarts_with_the_installers_defaults(tmp_path, monkeypatch):
    monkeypatch.setattr(LIMITS, "resolve_dkg_heap_mb", lambda ceiling=8192: 5000)

    env = _restart_environment(tmp_path, monkeypatch)

    assert "--max-old-space-size=5000" in env["NODE_OPTIONS"]
    assert env["DKG_STORE_QUEUE_LIMIT"] == "512"


def test_an_unsizeable_host_restarts_without_limits_instead_of_failing(tmp_path, monkeypatch, caplog):
    def too_small(ceiling=8192):
        raise LIMITS.ProcessLimitsError("effective memory limit is too small for DKG")

    monkeypatch.setattr(LIMITS, "resolve_dkg_heap_mb", too_small)

    env = _restart_environment(tmp_path, monkeypatch)

    assert "max-old-space-size" not in env.get("NODE_OPTIONS", "")
    assert "process limits unavailable" in caplog.text


@pytest.mark.parametrize("installer", ["scripts/blackbox-install.sh", "scripts/blackbox-install.ps1"])
def test_both_installers_record_the_limits_they_chose(installer):
    text = (REPO / installer).read_text(encoding="utf-8")

    assert "write-limits" in text


# --- the store shares the machine: half the memory, fewer sync slots below 8 GB (2026-10-22) ---

@pytest.mark.parametrize("memory_mb", [3896, 4096, 6144, 7167])
def test_below_7_gb_the_node_takes_a_third_and_runs_two_syncs_at_once(memory_mb):
    """BB-028 (live round 6, 4 GB): at half the memory for the heap and 4 syncs at once the node
    (959 MB) and its store (2,371 MB) filled the machine. Below the cap line the node is made
    smaller in the first place: a third of the memory for its heap, two transfers in flight."""
    with (
        mock.patch.object(LIMITS, "read_cgroup_memory_limit", return_value=None),
        mock.patch.object(LIMITS, "read_physical_memory", return_value=memory_mb * 1024 * 1024),
    ):
        assert LIMITS.resolve_dkg_heap_mb() == memory_mb // 3
        assert LIMITS.sync_slots() == (2, 4)


def test_from_7_gb_the_node_keeps_half_and_its_slots():
    assert LIMITS.sync_slots(7168) == (4, 8)
    assert LIMITS.sync_slots(8192) == (10, 20)
    assert LIMITS.sync_slots(16384) == (10, 20)
    assert LIMITS.sync_slots(None) == (10, 20)      # unknown memory: never a reason to slow the node down
    with (
        mock.patch.object(LIMITS, "read_cgroup_memory_limit", return_value=None),
        mock.patch.object(LIMITS, "read_physical_memory", return_value=7168 * 1024 * 1024),
    ):
        assert LIMITS.resolve_dkg_heap_mb() == 3584


def test_the_node_profile_carries_the_machines_slots(monkeypatch):
    from plugins.blackbox.sync import node_profile

    monkeypatch.setattr(LIMITS, "effective_memory_mb", lambda: 4096)
    settings = node_profile.node_sync_settings(BlackboxConfig(context_graph_id="0xowner/other-graph"))

    assert (settings["DKG_SYNC_GLOBAL_MAX_INFLIGHT"], settings["DKG_SYNC_GLOBAL_QUEUE_LIMIT"]) == ("2", "4")


@pytest.mark.parametrize("memory_mb", [3896, 4096, 6144, 7167])
def test_a_machine_below_8_gb_caps_the_node_and_its_store_and_leaves_the_person_room(memory_mb):
    """BB-PENDING-980c58 (live round 6, 4 GB): the store reached 2,371 MB beside a 959 MB node, the
    machine fell to 40 MB available and the kernel killed the store. Below the installer's 8 GB line
    the node's cgroup is capped: reclaim from MemoryHigh, a hard MemoryMax under the machine's memory."""
    cap = LIMITS.memory_cap(memory_mb)
    assert cap is not None and 0 < cap.high_mb <= cap.max_mb < memory_mb
    assert memory_mb - cap.max_mb >= memory_mb // 5, "the person keeps a fifth or more"


def test_on_the_4_gb_bench_the_hard_line_leaves_800_mb_beside_the_dashboard():
    """Round 7's pass (BB-028): the machine keeps >= 800 MB available. At the cap's hard line the
    node and store hold MemoryMax; the dashboard held 180 MB in round 6."""
    bench_mb, dashboard_mb = 3896, 180
    assert bench_mb - LIMITS.memory_cap(bench_mb).max_mb - dashboard_mb >= 800


@pytest.mark.parametrize("memory_mb", [7168, 8192, 32768, None])
def test_an_8_gb_machine_or_unknown_memory_runs_the_node_uncapped(memory_mb, monkeypatch):
    monkeypatch.setattr(LIMITS, "effective_memory_mb", lambda: None)
    assert LIMITS.memory_cap(memory_mb) is None


def test_the_cap_follows_this_machines_effective_memory_cgroup_included(monkeypatch):
    monkeypatch.setattr(LIMITS, "read_cgroup_memory_limit", lambda: 4096 * 1024 * 1024)
    monkeypatch.setattr(LIMITS, "read_physical_memory", lambda: 64 * 1024 ** 3)
    assert LIMITS.memory_cap() == LIMITS.memory_cap(4096)
