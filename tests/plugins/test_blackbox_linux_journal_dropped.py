"""journald dropped messages from a person's programs: a Blackbox refusal mark may be among them.

DOM-006 N12.12 / LOOP-012 G1.4 (the manager's approved design). journald rate-limits each system
unit's logging and drops the rest. An agent that floods the journal first can get the real refusal
mark dropped with its own lines, and then deletes the hook's spooled note: nothing is left to read.
journald itself logs the drop (MESSAGE_ID a596d6fe…, its own driver message). The root helper reads
those (helper ``platform/linux/observe/journal_drops.rs``) and reports a ``journal-dropped`` event
for the person's unit; the plugin keeps it as a HIGH could-not-tell alert.

LES-226: the helper sends the new kind only to a plugin that announced it reads it (the system
plan's ``event_kinds``), because the report's reader refuses a whole report holding a kind it does
not know.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.network import mode as network_mode, system_api
from plugins.blackbox.shields.network.monitor import exposure, system_report
from plugins.blackbox.shields.network.respond import system_alerts
from plugins.blackbox.shields.shield_api import ShieldApiError

NOW = 1_795_300_000.0
DROPPED = {"kind": "journal-dropped", "ts": 1_795_299_990, "dropped": 9876, "uid": 1000}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(exposure, "_check_later", lambda paths: None)
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True, protections=(network_mode.DNS,)))
    return tmp_path


def _report(*events):
    return {"watching": True, "exposure": [], "persistence": [], "tamper": None, "posture": None, "fixes": [], "events": list(events)}


def test_the_system_plan_announces_every_kind_its_report_reads():
    plan = system_api.system_plan(None, {})
    assert "journal-dropped" in plan["event_kinds"]
    assert set(plan["event_kinds"]) == set(system_report.EVENT_KINDS)


def test_a_journal_drop_is_kept_and_shown_as_a_high_could_not_tell_alert():
    system_report.record(system_report.validate(_report(DROPPED), NOW))
    shown = [alert for alert in system_alerts.alerts() if alert["kind"] == "journal-dropped"]
    assert shown and shown[0]["severity"] == "high"
    assert "9876" in shown[0]["text"] and "refused" in shown[0]["text"]


@pytest.mark.parametrize("bad", [{"dropped": -1}, {"dropped": "many"}, {"uid": -5}, {"uid": 2**32}])
def test_a_drop_with_a_bad_count_or_person_is_refused(bad):
    with pytest.raises(ShieldApiError):
        system_report.validate(_report({**DROPPED, **bad}), NOW)


def test_with_network_shield_off_the_drop_is_still_announced_kept_and_shown(monkeypatch):
    """The manager's decision: a dropped refusal mark matters with every shield, so the watch runs
    whenever Blackbox is installed. With Network Shield off the plan still announces the kind, and the
    helper's not-watching report (system_guard.rs quiet_report) is kept and shown."""
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build())
    plan = system_api.system_plan(None, {})
    assert not plan["watch"] and "journal-dropped" in plan["event_kinds"]
    system_report.record(system_report.validate({"watching": False, "at": NOW, "events": [DROPPED]}, NOW))
    assert [alert["severity"] for alert in system_alerts.alerts() if alert["kind"] == "journal-dropped"] == ["high"]
