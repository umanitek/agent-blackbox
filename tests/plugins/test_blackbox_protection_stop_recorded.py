"""Turning protection off and on leaves a trace (BB-246; plugins/blackbox/audit/protection_log.py, notify/).

``blackbox stop`` and ``blackbox start`` worked, but the protection log had no entry for either and no notice said so:
the time Blackbox was off could not be seen later.

* Every way protection is switched — the dashboard's route, the engine, ``blackbox start`` with no engine — adds one
  chained entry saying who and when, and the notifier tells the person.
* What changed nothing (a start while it runs, a second stop) adds nothing.
* A log that can not be written never keeps protection off.

The entries are written by the product's own callers and read back by the notifier's real collector.
"""

from __future__ import annotations

import json
import time

import pytest

from plugins.blackbox import approvals, audit
from plugins.blackbox.audit import protection_log
from plugins.blackbox.engine import configuration, models
from plugins.blackbox.kernel import protection_stop
from plugins.blackbox.notify import feed, policy
from plugins.blackbox.notify.sources import Collector


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    feed.reset()
    yield tmp_path / "bb"
    feed.reset()


@pytest.fixture
def route(monkeypatch):
    """``route(stopped)``: ``POST /api/protection/stop`` as the gate hands it on, once the person confirmed a Stop."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from plugins.blackbox.dashboard import protection_routes
    app = FastAPI()
    protection_routes.register(app, lambda *a, **k: None)
    client = TestClient(app)
    return lambda stopped: client.post("/api/protection/stop", json={"stopped": stopped})


def _entries(home) -> list[tuple[str, str, str]]:
    path = home / "protection-log.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
    return [(row["kind"], row["what"], row["agent"]) for row in rows]


def _collector() -> Collector:
    return Collector(read_alerts=list, read_findings=list, read_live=dict, read_asks=list)


def _start_without_an_engine() -> None:
    down = type("Down", (), {"running": False, "why_not_running": "not running"})()
    assert approvals.stop_command.start(bb=down) == 0


def test_a_stop_and_a_start_on_the_dashboard_are_logged_and_told(home, route):
    collector = _collector()
    assert collector.collect() == []
    before = time.time()
    assert route(True).json() == {"ok": True, "stopped": True}
    assert _entries(home) == [("protection", "stopped", "person")]
    [stopped] = collector.collect()
    assert "stopped" in stopped.title and "not checked" in stopped.body and before - 1 <= stopped.ts <= time.time()
    assert time.strftime("%H:%M", time.localtime(stopped.ts)) in stopped.body and "confirm" in stopped.body
    assert route(False).json() == {"ok": True, "stopped": False}
    assert _entries(home)[1:] == [("protection", "started", "dashboard")]
    [started] = collector.collect()
    assert "on again" in started.title and "dashboard" in started.body
    assert audit.protection_log.verify().state == "ok" and collector.collect() == []


def test_the_engines_start_is_logged_and_told(home):
    """What ``blackbox start`` and an app send; the engine's Stop is the same call once the person confirmed it."""
    protection_log.stop_protection()
    collector = _collector()
    collector.collect()
    configuration.set_protection(models.ProtectionChange(stopped=False))
    assert not protection_stop.stopped() and _entries(home)[1:] == [("protection", "started", "engine")]
    assert [notice.kind for notice in collector.collect()] == ["protection-started"]


def test_a_start_while_no_engine_runs_is_told_once_the_dashboard_runs(home):
    """No notifier runs then, and the collector's first look only learns: this one is told all the same, once."""
    protection_log.stop_protection()
    _start_without_an_engine()
    assert not protection_stop.stopped() and _entries(home)[1:] == [("protection", "started", "terminal")]
    told = _collector().collect()
    assert [notice.kind for notice in told] == ["protection-stopped", "protection-started"]
    assert all(feed.publish(notice) for notice in told)
    feed.reset()   # the dashboard starts again: the feed on disk knows them
    assert [feed.publish(notice) for notice in _collector().collect()] == [None, None]
    assert _collector().collect(now=time.time() + 3 * 86400) == [], "an old switch is not news"


def test_what_switches_nothing_is_not_logged(home, route):
    _start_without_an_engine()
    route(False)
    assert _entries(home) == []
    route(True)
    since = protection_stop.since()
    route(True)
    assert len(_entries(home)) == 1 and protection_stop.since() == since, "a second stop does not move when it began"


def test_a_log_that_can_not_be_written_never_keeps_protection_off(home, monkeypatch, caplog):
    protection_log.stop_protection()

    def busy(*_a, **_k):
        raise OSError("the protection log is busy")
    monkeypatch.setattr(protection_log, "append", busy)
    _start_without_an_engine()
    assert not protection_stop.stopped() and "could not enter the protection log" in caplog.text


def test_a_stop_is_shown_in_quiet_hours_too(home):
    collector = _collector()
    collector.collect()
    protection_log.stop_protection()
    [notice] = collector.collect()
    noon = time.mktime((2026, 12, 25, 12, 0, 0, 0, 0, -1))
    quiet = policy.Policy(quiet_hours="00:00-23:59")
    assert not policy.held(quiet, notice, noon)
