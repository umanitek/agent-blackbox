"""The node is paused before it fills the disk and started again once there is room (FIX-0624, D-5).

EF-036 / EF-037: the node's graph download filled the disk, other apps failed and the store came
back corrupt. Owner decision D-5: stop the node through its service below a floor (2 GiB or 2 % of
the disk, whichever is more), say so, start it again at the floor + 1 GiB, and let nothing else
restart it meanwhile.
"""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from plugins.blackbox.kernel import node_pause
from plugins.blackbox.kernel.dkg_client import DkgError
from plugins.blackbox.kernel.health import operator_health
from plugins.blackbox.kernel.health.inputs import HealthInputs
from plugins.blackbox.sync import managed_node
from plugins.blackbox.sync.platform import linux
from plugins.blackbox.sync.platform.model import NodeService
from plugins.blackbox.sync.store_repair import disk_floor

GIB = node_pause.GIB
TOTAL = 100 * GIB


class FakeService(NodeService):
    def __init__(self, calls: list) -> None:
        super().__init__("blackbox-dkg.service", ("true",), ("restart",), ("stop",))
        object.__setattr__(self, "calls", calls)

    def stop(self):
        self.calls.append("stop")
        return subprocess.CompletedProcess([], 0, "", "")

    def restart(self):
        self.calls.append("start")
        return subprocess.CompletedProcess([], 0, "", "")


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    return SimpleNamespace(dkg_home=str(tmp_path / "dkg"), dkg_bin=str(tmp_path / "dkg" / "bin" / "dkg"))


def test_the_floor_is_two_gigabytes_or_two_percent_and_resuming_needs_a_margin():
    assert node_pause.floor_bytes(100 * GIB) == 2 * GIB and node_pause.floor_bytes(1000 * GIB) == 20 * GIB
    assert node_pause.should_pause(int(1.9 * GIB), TOTAL) and not node_pause.should_pause(2 * GIB, TOTAL)
    assert not node_pause.may_resume(int(2.5 * GIB), TOTAL) and node_pause.may_resume(3 * GIB, TOTAL)


def test_low_disk_stops_the_node_through_its_service_once_and_room_starts_it_again(cfg):
    calls: list = []
    free = {"now": int(1.5 * GIB)}

    def run() -> str:
        return disk_floor.check(cfg, usage=lambda path: SimpleNamespace(free=free["now"], total=TOTAL),
                                service_for=lambda c: FakeService(calls))

    assert run() == disk_floor.PAUSED and calls == ["stop"] and "1.5 GB free" in node_pause.reason()
    assert run() == "" and calls == ["stop"]                     # stopped once, not every beat
    free["now"] = int(2.5 * GIB)
    assert run() == "" and node_pause.reason()                   # above the floor, below the margin: still paused
    free["now"] = 4 * GIB
    assert run() == disk_floor.RESUMED and calls == ["stop", "start"] and node_pause.reason() == ""


def test_without_a_service_to_stop_it_nothing_is_marked(cfg):
    assert disk_floor.check(cfg, usage=lambda path: SimpleNamespace(free=GIB, total=TOTAL),
                            service_for=lambda c: None) == "" and node_pause.reason() == ""


def test_while_paused_a_sync_does_not_restart_the_node_and_health_says_why(cfg):
    node_pause.write(GIB, TOTAL)
    with pytest.raises(DkgError, match="paused to protect the disk"):
        managed_node._restart_managed_dkg(cfg)
    items = operator_health(HealthInputs(node_reachable=False, ruleset_age_s=0, sync_interval_s=3600, rule_count=10,
                                         node_paused=node_pause.reason()))
    assert any("paused to protect the disk" in item.message and item.klass.value == "action" for item in items)


def test_each_service_manager_stops_without_restarting_by_itself():
    assert linux.service_for_unit("blackbox-dkg.service").stop_argv == ("systemctl", "stop", "blackbox-dkg.service")
