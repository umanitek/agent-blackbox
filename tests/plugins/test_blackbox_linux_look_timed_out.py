"""A home the root watch could not look at in time is said, never silently stale.

DOM-006 N32 (the manager's order: time-box the root watch). The Linux helper now reads each home on
a thread of its own with a deadline (helper ``platform/linux/observe/home_looks.rs``): one read that
never answers (a FUSE folder the person mounted) used to stall the whole system watch. A home that
does not answer keeps its last items and is reported ONCE as a ``look-timed-out`` event: could-not-
tell for what starts by itself in that home. LES-226: the plugin announces the kind before the
helper sends it.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.network import mode as network_mode, system_api
from plugins.blackbox.shields.network.monitor import exposure, system_report
from plugins.blackbox.shields.network.respond import system_alerts
from plugins.blackbox.shields.shield_api import ShieldApiError

NOW = 1_795_300_000.0
TIMED_OUT = {"kind": "look-timed-out", "ts": 1_795_299_990, "uid": 1000}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(exposure, "_check_later", lambda paths: None)
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True, protections=(network_mode.DNS,)))
    return tmp_path


def _report(*events):
    return {"watching": True, "exposure": [], "persistence": [], "tamper": None, "posture": None, "fixes": [], "events": list(events)}


def test_the_plan_announces_the_kind():
    assert "look-timed-out" in system_api.system_plan(None, {})["event_kinds"]


@pytest.mark.parametrize("uid", [1000, None])
def test_a_timed_out_home_is_kept_and_shown_as_could_not_tell(uid):
    system_report.record(system_report.validate(_report({**TIMED_OUT, "uid": uid}), NOW))
    shown = [alert for alert in system_alerts.alerts() if alert["kind"] == "look-timed-out"]
    assert shown and shown[0]["severity"] == "medium"
    assert "could not" in shown[0]["text"] and (str(uid) in shown[0]["text"] if uid is not None else True)


@pytest.mark.parametrize("uid", [-1, "root", 2**32])
def test_a_bad_uid_is_refused(uid):
    with pytest.raises(ShieldApiError):
        system_report.validate(_report({**TIMED_OUT, "uid": uid}), NOW)
