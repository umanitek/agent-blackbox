"""A freeze reaches the person as a notice — with Network Shield off, and again after an upgrade (BB-411).

A freeze works whether or not Network Shield is engaged (SSH access and the freeze are not switched off with the
shield — an organisation's machine's default), and it is kept only in the shield's events. So the notice must not
wait on the shield's switch, and a freeze still in force after an upgrade must be announced to the fresh notifier.

Contracts:
* the freeze is offered to the notifier WHATEVER the switch (``Shield.always_alerts`` -> ``shields.alerts``); the
  shield's other alerts stay behind the switch;
* it is told once whether the shield is on or off (de-duplicated by key);
* a freeze in force now survives the notifier's cold start (``notify.wording.TOLD_AT_START``), so a still-frozen
  machine is announced again after an upgrade; a bare freeze EVENT (an old "lifted") does not.
"""

from __future__ import annotations

import time
from dataclasses import replace

import pytest

from plugins.blackbox import shields
from plugins.blackbox.kernel import settings
from plugins.blackbox.notify import feed, policy, wording
from plugins.blackbox.notify.deliver import Pump
from plugins.blackbox.notify.model import Delivery
from plugins.blackbox.notify.sources import Collector
from plugins.blackbox.shields.network import alert_words, notices
from plugins.blackbox.shields.network.ssh_access import events, report_part
from plugins.blackbox.shields.network.ssh_access.model import FreezeState

FROZEN = FreezeState(frozen=True, freeze_id="frz-1", level="trusted", by="local", reason="test",
                     trigger="threat_connection", since=100.0, auto_release_at=0.0, organisation="", in_effect=True)
NOT_FROZEN = FreezeState(frozen=False, freeze_id="", level="trusted", by="local", reason="", trigger="",
                         since=0.0, auto_release_at=0.0, organisation="", in_effect=False)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    # The notice feed caches its rows in a module global (loaded once per process); reset it so each test's feed is
    # its own temp home's, not a prior test's.
    feed._state.update(loaded=False, rows=[], ids=set(), seq=0, delivered=0)
    return tmp_path


def _freeze(monkeypatch, state=FROZEN):
    monkeypatch.setattr(notices, "freeze_state", lambda *a, **k: state)


def _kinds(alerts):
    return [alert.kind for alert in alerts]


def test_the_freeze_is_offered_whatever_the_switch_but_the_rest_stays_behind_it(monkeypatch):
    """Item 1: Network Shield off, a freeze in force and a standing sudo alert set. shields.alerts() (what the
    notifier reads) has the freeze; the sudo alert, which is behind the switch, is not."""
    _freeze(monkeypatch)
    monkeypatch.setattr(notices.system_report, "snapshot", lambda: {"at": 5.0, "posture": {"passwordless_sudo": "yes"}})
    kinds = _kinds(shields.alerts(limit=100))
    assert "freeze-started" in kinds, kinds                 # the freeze reaches the notifier with the shield off
    assert "passwordless-sudo" not in kinds, kinds          # the shield's other alerts stay behind the switch


def test_the_freeze_is_told_once_when_the_shield_is_on(monkeypatch):
    """Item 1, the other way: with the shield on the freeze is offered by both paths; it is de-duplicated to one."""
    assert settings._persist({"shields": {"network-shield": {"enabled": True}}})
    shields.reload_registry()
    _freeze(monkeypatch)
    assert _kinds(shields.alerts(limit=100)).count("freeze-started") == 1


def test_shield_alerts_leaves_the_freeze_out_and_freeze_alerts_carries_it(monkeypatch):
    """The split that avoids a double notice: shield_alerts (behind the switch) omits the freeze kinds; freeze_alerts
    (offered whatever the switch) carries the freeze in force, lock-screen safe."""
    _freeze(monkeypatch)
    events.keep([{"kind": "freeze_tampered", "ts": 50.0, "what": "the firewall rule"}])
    assert "freeze-started" not in _kinds(notices.shield_alerts())
    freeze = {alert.kind: alert for alert in notices.freeze_alerts()}
    assert "freeze-started" in freeze and "freeze-tampered" in freeze
    start = freeze["freeze-started"]
    assert start.key == "network:freeze-in-force:frz-1"     # keyed on the freeze, so told once / survives a restart
    assert start.text == alert_words.WORDS["freeze-started"][1]
    assert "threat" not in start.title.lower() and "threat" not in start.text.lower()   # lock-screen safe
    assert "threat connection" in start.detail                                          # the trigger is in-app only


def test_a_freeze_in_force_survives_the_notifiers_cold_start(monkeypatch):
    """Item 2: the notifier's first reading only learns (a dashboard start is not news), EXCEPT a freeze still in
    force — so a machine frozen across an upgrade is announced to the fresh notifier. A bare 'lifted' event is not."""
    _freeze(monkeypatch)
    ended = notices._alert({"kind": "freeze-ended", "ts": 9.0, "severity": "high", "text": "The freeze was lifted."})
    collector = Collector(read_alerts=lambda: notices.freeze_alerts() + [ended],
                          read_findings=list, read_live=dict,
                          read_owners=lambda: (lambda row: None), read_asks=list)
    first = collector.collect(now=1000.0)
    kinds = [notice.kind for notice in first]
    assert "shield:freeze-started" in kinds, kinds          # the still-in-force freeze is announced on a cold start
    assert "shield:freeze-ended" not in kinds, kinds        # a bare past event is not re-announced
    assert "shield:freeze-started" in wording.TOLD_AT_START


def test_no_freeze_no_in_force_alert(monkeypatch):
    """When nothing is frozen, freeze_alerts offers no in-force alert."""
    _freeze(monkeypatch, NOT_FROZEN)
    assert "freeze-started" not in _kinds(notices.freeze_alerts())


# ---- BB-411 second round ------------------------------------------------------------------------------------------

def _own_freeze_alert(monkeypatch, state):
    _freeze(monkeypatch, state)
    return next(a for a in notices.freeze_alerts() if a.kind == "freeze-started")


def test_a_freeze_only_asked_for_does_not_claim_the_network_is_cut(monkeypatch):
    """Review item 1: with no helper (or before it takes the freeze), in_effect is false — the notice must not say
    the network is cut, only that agents are paused and the network is not yet confirmed closed."""
    asked = replace(FROZEN, freeze_id="frz-2", in_effect=False)
    alert = _own_freeze_alert(monkeypatch, asked)
    assert "not confirmed closed" in alert.text.lower() and "cut" not in alert.text.lower()
    assert alert.key == "network:freeze-asked:frz-2"


def test_a_freeze_in_effect_says_the_network_is_cut_under_its_own_key(monkeypatch):
    """Review item 1: once the helper confirms (in_effect), the real 'network cut' notice is told — under its own
    key, so it is a notice of its own after the 'being frozen' one."""
    alert = _own_freeze_alert(monkeypatch, replace(FROZEN, freeze_id="frz-1", in_effect=True))
    assert "cut" in alert.text.lower()
    assert alert.key == "network:freeze-in-force:frz-1"


def _pump(monkeypatch, state):
    _freeze(monkeypatch, state)
    collector = Collector(read_alerts=lambda: notices.freeze_alerts(), read_findings=list, read_live=dict,
                          read_owners=lambda: (lambda row: None), read_asks=list)
    shown: list = []
    pump = Pump(collector=collector, send=lambda notice, details: shown.append(notice) or Delivery(outcome="shown"),
                read_policy=policy.Policy)
    return pump, shown


def _froze(n: int) -> bool:
    return any(notice.kind == "shield:freeze-started" for notice in n)


def test_a_freeze_in_force_recently_is_shown_on_the_screen(monkeypatch):
    """Review item 2 (through the real Pump): a freeze that began a minute ago is shown."""
    now = 1_000_000.0
    pump, shown = _pump(monkeypatch, replace(FROZEN, freeze_id="frz-r", since=now - 60, in_effect=True))
    pump.step(now=now)
    assert _froze(shown)


def test_a_freeze_that_began_hours_ago_goes_to_the_history_only(monkeypatch):
    """Review item 2: a freeze three hours old is not shown on the screen (older than the deliver window); it is in
    the feed's history, so the changelog no longer over-promises it is re-shown."""
    now = 1_000_000.0
    pump, shown = _pump(monkeypatch, replace(FROZEN, freeze_id="frz-o", since=now - 3 * 3600, in_effect=True))
    published = pump.step(now=now)
    assert _froze(published) and not _froze(shown)


def test_a_freeze_already_in_the_feed_is_not_published_again(monkeypatch):
    """Review item 2: the same freeze (same id) is published once, not on every tick."""
    now = 1_000_000.0
    pump, _shown = _pump(monkeypatch, replace(FROZEN, freeze_id="frz-r", since=now - 60, in_effect=True))
    first = pump.step(now=now + 1)
    second = pump.step(now=now + 2)
    assert _froze(first) and not _froze(second)


def _freeze_report(now, *, supported, in_effect, freeze_id="a" * 32):
    """A validated helper report for a freeze: ``supported`` False is a system that can not close the network (macOS)."""
    raw = {"level": "flag",
           "freeze": {"supported": supported, "frozen": True, "in_effect": in_effect, "freeze_id": freeze_id,
                      "level": "trusted", "by": "local", "trigger": "threat_connection"},
           "events": [{"kind": "freeze_started", "ts": now, "trigger": "threat_connection"}],
           "answered": []}
    return report_part.validate(raw, now)


def test_a_mac_freeze_says_the_network_stays_open_in_the_record_and_the_notice():
    """BB-425 + BB-411 (Mac wording): a freeze on a system that can not close the network (the helper reports
    ``supported`` False) only pauses the agents — the network stays open. The SSH access record and the freeze notice
    must say that, not "the network is cut" (record) nor "not confirmed closed yet" (notice, which would never resolve
    on a Mac because the network is never closed). Driven through the real helper report, not a faked wording."""
    now = time.time()   # the notice reads "fresh" against the real clock, so the report must be stamped now
    report_part.record(_freeze_report(now, supported=False, in_effect=False), now)

    [record] = [event for event in events.recent(20) if event["kind"] == "freeze_started"]
    assert "network stays open" in record["text"].lower(), record["text"]
    assert "network is cut" not in record["text"].lower(), record["text"]

    [notice] = [alert for alert in notices.freeze_alerts() if alert.kind == "freeze-started"]
    assert "network stays open" in notice.text.lower(), notice.text
    assert "not confirmed closed" not in notice.text.lower(), notice.text
    assert notice.key == "network:freeze-in-force:" + "a" * 32, notice.key   # settled, not "freeze-asked"


def test_a_freeze_that_closes_the_network_still_says_it_is_cut():
    """Guard against over-correction: where the network IS closed (the helper confirms it in effect — Linux), the
    record and the notice keep the "network is cut" wording."""
    now = time.time()
    report_part.record(_freeze_report(now, supported=True, in_effect=True, freeze_id="b" * 32), now)

    [record] = [event for event in events.recent(20) if event["kind"] == "freeze_started"]
    assert "network is cut" in record["text"].lower(), record["text"]
    assert "stays open" not in record["text"].lower(), record["text"]

    [notice] = [alert for alert in notices.freeze_alerts() if alert.kind == "freeze-started"]
    assert "network is cut" in notice.detail.lower(), notice.detail
    assert notice.key == "network:freeze-in-force:" + "b" * 32, notice.key
