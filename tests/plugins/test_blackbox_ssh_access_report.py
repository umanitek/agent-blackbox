"""SSH access: what the root helper REFUSED reaches this side and any add-on (``shields/network/ssh_access``:
report_part, events). BB-019 (live round 4, items 3, 4 and 7): the helper refused a Strict that wrote nothing
anyone could use, and refused a statement the person had rewritten, but said so to nobody; and the add-on read
the level asked, never whether sshd follows it.

Contracts: a helper report carrying ``ssh_control_refused`` or ``organisation_statement_refused`` is taken
whole (one unknown kind refuses a whole report), each told in words with its reason and a severity an
organisation alerts on; :func:`control_state` is what the helper MEASURED (in effect, or why not), unknown —
never in effect — once its report is stale (LES-159, LES-166).
"""

from __future__ import annotations

import time

import pytest

from _blackbox_loader import load_blackbox

network_mode = load_blackbox("shields.network.mode")
ssh_access = load_blackbox("shields.network.ssh_access")
report_part = load_blackbox("shields.network.ssh_access.report_part")
events = load_blackbox("shields.network.ssh_access.events")

LOCKOUT = "SSH access can not be strict or maximum with no approved key or certificate authority: nobody could log in"
TAMPERED = "the organisation's statement is not signed by the pinned organisation key"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setattr(network_mode, "stored_section", dict)
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=False))
    return tmp_path


def _report(now: float, **part) -> None:
    report_part.record(report_part.validate({"level": "strict", "freeze": None, **part}, now), now)


def test_a_refused_tightening_and_a_refused_statement_are_taken_and_told_with_their_reason():
    now = time.time()
    _report(now, control={"applied": False, "in_effect": False, "error": LOCKOUT},
            organisation={"pinned": True, "machine_id": "m-1", "issued_at": 5, "error": TAMPERED},
            events=[{"kind": "ssh_control_refused", "ts": int(now), "what": LOCKOUT, "level": "strict"},
                    {"kind": "organisation_statement_refused", "ts": int(now), "what": TAMPERED}])
    told = {event["kind"]: event for event in ssh_access.recent_events(10)}
    assert told["ssh_control_refused"]["severity"] == "high"
    assert "nobody could log in" in told["ssh_control_refused"]["text"] and "strict" in told["ssh_control_refused"]["text"]
    assert told["organisation_statement_refused"]["severity"] == "high"
    assert "not signed" in told["organisation_statement_refused"]["text"]
    assert "keeps the last rules it verified" in told["organisation_statement_refused"]["text"]
    outcomes = {event.identifier: event.outcome for event in events.shield_events()}
    assert outcomes["network:organisation_statement_refused"] == "blocked"
    assert outcomes["network:ssh_control_refused"] == "flagged"


def test_control_state_is_what_the_helper_measured_with_why_not():
    now = time.time()
    _report(now, control={"applied": False, "in_effect": False, "error": LOCKOUT},
            organisation={"pinned": True, "machine_id": "m-1", "issued_at": 5, "error": TAMPERED})
    assert ssh_access.control_state(now) == ssh_access.ControlState(
        controlled=True, in_effect=False, error=LOCKOUT, organisation_error=TAMPERED)
    _report(now + 1, control={"applied": True, "in_effect": True, "error": None})
    assert ssh_access.control_state(now + 1) == ssh_access.ControlState(
        controlled=True, in_effect=True, error="", organisation_error="")


def test_control_state_is_unknown_never_in_effect_once_the_report_is_stale_or_before_any():
    assert ssh_access.control_state().in_effect is None
    now = time.time()
    _report(now, control={"applied": True, "in_effect": True, "error": None})
    assert ssh_access.control_state(now + report_part.STALE_AFTER_SECONDS + 1).in_effect is None


def test_at_flag_with_no_freeze_sshd_is_not_controlled():
    now = time.time()
    report_part.record(report_part.validate({"level": "flag", "control": {"applied": False}, "freeze": None}, now), now)
    assert ssh_access.control_state(now).controlled is False


def test_a_log_of_logins_that_can_not_be_read_is_told_with_its_reason():
    """BB-230: a login too short for the live look is read from sshd's log; when it can not be, the person is told."""
    now, why = time.time(), "the system journal is not being kept"
    plan_part, organisation = load_blackbox("shields.network.ssh_access.plan_part"), load_blackbox("shields.network.ssh_access.organisation")
    assert "ssh_log_unreadable" in plan_part.ssh_part(organisation.effective(now), now)["event_kinds"], "the helper sends only kinds named"
    _report(now, events=[{"kind": "ssh_log_unreadable", "ts": int(now), "what": why}])
    [event] = ssh_access.recent_events(10)
    assert (event["kind"], event["severity"]) == ("ssh_log_unreadable", "medium")
    assert why in event["text"] and "may not be reported" in event["text"]
    [shown] = events.shield_events()
    assert (shown.identifier, shown.outcome) == ("network:ssh_log_unreadable", "flagged")
