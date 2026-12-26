"""The node is paused before it fills the disk and started again once there is room (FIX-0624, D-5).

EF-036 / EF-037: the node's graph download filled the disk, other apps failed and the store came
back corrupt. Owner decision D-5: stop the node through its service below a floor (2 GiB or 2 % of
the disk, whichever is more), say so, start it again at the floor + 1 GiB, and let nothing else
restart it meanwhile.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox import cli
from plugins.blackbox.kernel import bundled_sdk, node_pause
from plugins.blackbox.kernel.dkg_client import DkgError
from plugins.blackbox.kernel.health import operator_health
from plugins.blackbox.kernel.health.inputs import HealthInputs
from plugins.blackbox.notify import feed
from plugins.blackbox.notify.sources import Collector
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


def _collector() -> Collector:
    return Collector(read_alerts=list, read_findings=list, read_live=dict, read_asks=list)


@pytest.fixture
def disk(cfg):
    """``disk(free)``: the real disk check with *free* bytes left, on a service that stops and starts."""
    Path(os.environ["BLACKBOX_HOME"]).mkdir()
    feed.reset()
    yield lambda free: disk_floor.check(cfg, usage=lambda path: SimpleNamespace(free=int(free), total=TOTAL),
                                        service_for=lambda c: FakeService([]))
    feed.reset()


def test_the_person_is_told_when_the_pause_turns_graph_checks_off_and_when_it_ends(disk):
    """BB-312: a rebuild filled the disk, the node was paused for four minutes and no notice said so."""
    collector = _collector()
    assert collector.collect() == []
    disk(1.8 * GIB)
    [paused] = collector.collect()
    assert (paused.kind, paused.level, paused.category) == ("graph-checks-paused", "warning", "security")
    assert "1.8 GB free" in paused.body and "not checked against" in paused.body and "by itself" in paused.body
    assert collector.collect() == [], "told once, not every look"
    disk(4 * GIB)
    [resumed] = collector.collect()
    assert (resumed.kind, resumed.level) == ("graph-checks-resumed", "info") and collector.collect() == []
    disk(GIB)
    assert [notice.kind for notice in collector.collect()] == ["graph-checks-paused"], "a second pause is news again"


def test_a_pause_from_before_the_dashboard_started_is_told_once(disk):
    disk(GIB)
    [paused] = _collector().collect()
    assert feed.publish(paused) is not None
    feed.reset()   # the dashboard starts again: the feed on disk knows it
    assert [feed.publish(notice) for notice in _collector().collect()] == [None]


def test_a_mark_that_can_not_be_read_is_still_a_pause_the_person_is_told_of(disk):
    disk(GIB)
    node_pause.mark_path().write_text("{", encoding="utf-8")
    assert [notice.kind for notice in _collector().collect()] == ["graph-checks-paused"]


def test_while_paused_nothing_says_to_sync_or_that_the_node_is_starting(cfg):
    """The advice was `blackbox sync --wait`, which a paused node refuses."""
    node_pause.write(GIB, TOTAL)
    for starting in (True, False):
        items = operator_health(HealthInputs(node_reachable=False, node_starting=starting, ruleset_age_s=0, sync_interval_s=3600,
                                             rule_count=10, verified_lookup_problem="the store did not answer",
                                             node_paused=node_pause.reason()))
        said = " ".join(f"{item.message} {item.what_to_do}" for item in items)
        assert "sync --wait" not in said and "starting" not in said and "unreachable" not in said
        assert "DEGRADED" in said and "checks against the graph are off" in said


def test_status_says_paused_where_it_says_protection_is_on(cfg, monkeypatch, capsys):
    engine = SimpleNamespace(running=True, scope="owner", health=lambda: SimpleNamespace(engine_version="1", state="ok"),
                             protection=SimpleNamespace(get=lambda: SimpleNamespace(stopped=False)),
                             approvals=SimpleNamespace(list=lambda: SimpleNamespace(items=[])))
    monkeypatch.setattr(bundled_sdk, "connect", lambda *a, **k: engine)
    rules = SimpleNamespace(verified_scope=SimpleNamespace(ready=True, store_url="http://127.0.0.1:1", assertion_graphs=()))
    cli._print_engine()
    assert "paused" not in capsys.readouterr().out
    node_pause.write(GIB, TOTAL)
    cli._print_engine()
    assert "protection:        on, but checks against the threat graph are paused" in capsys.readouterr().out
    line = cli._verified_lookups_text(rules)
    assert line.startswith("PAUSED") and "1.0 GB free" in line and "not being checked" in line


def test_each_service_manager_stops_without_restarting_by_itself():
    assert linux.service_for_unit("blackbox-dkg.service").stop_argv == ("systemctl", "stop", "blackbox-dkg.service")
