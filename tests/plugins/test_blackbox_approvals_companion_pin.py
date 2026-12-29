"""The companion app is held to the program the person confirmed: its own certificate, pinned at the first pairing.

S4 (DEC-317, DEC-316, DEC-314): a key alone does not say which program sends it. The dashboard's token is handed to
any loopback client, so a program that once saw the person confirm a pairing could pair a key of its own later, or
answer with a key it stole. Where apps are pinned (macOS), the first pairing the person confirmed pins the
program that sent it; every later pairing and every answer must come from that program:

* the same pinned app pairs again after a restart without asking the person;
* an app signed with another certificate is a new identity: held for the person, never silently re-pinned;
* another program's later key or answer is refused and recorded HIGH, even with a valid proof;
* a program that could not be checked is never trusted.

These tests drive the store with a stand-in for the signature check (the real one is
``test_blackbox_code_signing_pinned.py``), keeping the pin in a temp home.
"""

from __future__ import annotations

import json

import pytest

from plugins.blackbox.approvals import companion, store as store_mod
from plugins.blackbox.approvals.companion import Caller, CompanionPin
from plugins.blackbox.approvals.store import Approvals, answer_message, pair_message, sign
from tests.plugins._companion_pins import (APP, COMPANION, FIRST_KEY, NEW_CERTIFICATE, OTHER, PROGRAMS_KEY, RESIGNED,
                                           SECOND_KEY, StandIn, paired_store)


@pytest.fixture
def pins(tmp_path):
    return StandIn(tmp_path)


def test_the_first_pairing_the_person_confirmed_pins_the_program_that_sent_it(pins):
    paired_store(pins)
    assert pins.saved() == COMPANION
    saved = pins._path()
    assert json.loads(saved.read_text(encoding="utf-8")) == {
        "identifier": "com.example.companion", "leaf_sha1": "b" * 40, "leaf_sha256": "a" * 64}
    assert saved.stat().st_mode & 0o777 == 0o600


def test_no_pairing_is_held_for_a_program_whose_signature_can_not_be_read(tmp_path):
    """The security review, AO2: a person's password would otherwise confirm an identity nothing could read."""
    pins = StandIn(tmp_path, unreadable=True)
    store = Approvals(companion=pins)
    assert store.hold_pair(FIRST_KEY.hex(), caller=pins.caller(APP)) is None and store.waiting() == []
    assert not store.pair(FIRST_KEY.hex(), caller=pins.caller(APP)) and pins.saved() is None


def test_a_held_pairing_is_bound_to_the_program_that_asked_and_pins_only_that_one(pins):
    """The security review, AO2: the person confirmed the app that asked. Another program sending the same key
    once it was confirmed is not pinned, and it is recorded."""
    store = Approvals(companion=pins)
    held = store.hold_pair(FIRST_KEY.hex(), caller=pins.caller(APP))
    assert "com.example.companion" in held.reasons[0] and ("a" * 16) in held.reasons[0]   # the person sees which app
    assert store.approve_confirmed(held.id)
    assert not store.pair(FIRST_KEY.hex(), caller=pins.caller(OTHER))
    assert pins.saved() is None and [program for program, _why in pins.alarms] == [OTHER]
    assert store.pair(FIRST_KEY.hex(), caller=pins.caller(APP)) and pins.saved() == COMPANION


def test_one_key_held_for_two_programs_is_contested(pins):
    store = Approvals(companion=pins)
    mine = store.hold_pair(FIRST_KEY.hex(), caller=pins.caller(APP))
    store.hold_pair(FIRST_KEY.hex(), caller=pins.caller(OTHER))
    assert store.contested(mine.id) and not store.approve_confirmed(mine.id)


def test_after_a_restart_the_pinned_app_pairs_again_without_asking_the_person(pins):
    paired_store(pins)
    restarted = Approvals(companion=pins)   # a new dashboard run: no key in memory, the pin on disk
    assert restarted.pair(SECOND_KEY.hex(), caller=pins.caller(APP))
    assert restarted.paired() and restarted.waiting() == []


def test_after_a_restart_another_program_is_held_for_the_person_notpaired_store(pins):
    paired_store(pins)
    restarted = Approvals(companion=pins)
    assert not restarted.pair(PROGRAMS_KEY.hex(), caller=pins.caller(OTHER))
    assert not restarted.paired()
    assert restarted.hold_pair(PROGRAMS_KEY.hex(), caller=pins.caller(OTHER)) is not None   # what the route does next
    assert pins.saved() == COMPANION


def test_an_app_signed_with_a_new_certificate_is_held_for_the_person_and_re_pinned_only_once_they_confirm(pins):
    """The PM's addition to S4: a re-signed build with a new key is a new identity, never silently re-pinned."""
    store = paired_store(pins)
    proof = sign(FIRST_KEY, pair_message(SECOND_KEY.hex()))
    assert not store.pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))
    assert pins.saved() == COMPANION and pins.alarms
    held = store.hold_pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))
    assert held is not None and held.reasons[0].startswith(store_mod.REPLACE_REASON)
    assert not store.pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))   # still not confirmed
    assert store.approve_confirmed(held.id)
    assert store.pair(SECOND_KEY.hex(), proof, caller=pins.caller(RESIGNED))
    assert pins.saved() == NEW_CERTIFICATE


def test_a_re_pin_is_never_held_with_a_proof_that_does_not_fit(pins):
    store = paired_store(pins)
    assert store.hold_pair(PROGRAMS_KEY.hex(), "00", caller=pins.caller(OTHER)) is None


def test_no_re_pin_is_held_for_a_program_whose_signature_can_not_be_read(tmp_path):
    """The security review, AO2: never a re-pin prompt for an identity nothing could read."""
    store = paired_store(StandIn(tmp_path))
    store.companion = StandIn(tmp_path, unreadable=True)
    proof = sign(FIRST_KEY, pair_message(SECOND_KEY.hex()))
    assert store.hold_pair(SECOND_KEY.hex(), proof, caller=store.companion.caller(RESIGNED)) is None


def test_the_pinned_app_relaunching_with_a_fresh_key_pairs_it_with_the_old_keys_proof(pins):
    store = paired_store(pins)
    assert store.pair(SECOND_KEY.hex(), sign(FIRST_KEY, pair_message(SECOND_KEY.hex())), caller=pins.caller(APP))
    assert pins.alarms == []


def test_another_program_with_a_valid_proof_can_not_pair_a_key_and_is_recorded(pins):
    """A program that stole the app's key makes a valid proof: the program, not the proof, gives it away."""
    store = paired_store(pins)
    assert not store.pair(PROGRAMS_KEY.hex(), sign(FIRST_KEY, pair_message(PROGRAMS_KEY.hex())), caller=pins.caller(OTHER))
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch from Block to Audit mode"])
    assert store.answer(held.id, True, sign(FIRST_KEY, answer_message("approve", held)), caller=pins.caller(APP))
    assert [program for program, _why in pins.alarms] == [OTHER]


def test_an_answer_from_another_program_is_refused_and_recorded_even_with_a_valid_proof(pins):
    store = paired_store(pins)
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch from Block to Audit mode"])
    proof = sign(FIRST_KEY, answer_message("approve", held))
    assert not store.answer(held.id, True, proof, caller=pins.caller(OTHER))
    assert not store.answer(held.id, True, proof, caller=pins.caller(""))   # no program could be told
    assert [program for program, _why in pins.alarms] == [OTHER, ""]
    assert store.state(held.id) == store_mod.WAITING
    assert store.answer(held.id, True, proof, caller=pins.caller(APP))


def test_an_answer_whose_program_could_not_be_checked_is_never_trusted(tmp_path):
    store = paired_store(StandIn(tmp_path))
    held = store.hold("/api/settings", b"{}", ["x"])
    store.companion = StandIn(tmp_path, unreadable=True)   # codesign timed out this time
    assert not store.answer(held.id, True, sign(FIRST_KEY, answer_message("approve", held)), caller=store.companion.caller(APP))


def test_where_nothing_is_pinned_the_keys_proof_alone_decides(pins):
    store = Approvals(companion=pins)
    unpinned = Caller(OTHER, enforced=False)
    held = store.hold_pair(FIRST_KEY.hex(), caller=unpinned)
    assert store.approve_confirmed(held.id) and store.pair(FIRST_KEY.hex(), caller=unpinned)
    assert pins.saved() is None and pins.alarms == []
    change = store.hold("/api/settings", b"{}", ["x"])
    assert store.answer(change.id, True, sign(FIRST_KEY, answer_message("approve", change)), caller=unpinned)


@pytest.mark.parametrize("text", [
    "not json",
    json.dumps(["a list"]),
    json.dumps({"identifier": 'com.example" or anchor apple', "leaf_sha256": "a" * 64, "leaf_sha1": "b" * 40}),
    json.dumps({"identifier": "com.example.companion", "leaf_sha256": "A" * 64, "leaf_sha1": "b" * 40}),
    json.dumps({"identifier": "com.example.companion", "leaf_sha256": "a" * 64}),
])
def test_a_pin_file_that_can_not_be_read_whole_pins_nothing(pins, text):
    """Then the next first pairing asks the person again: an unreadable pin never trusts anyone."""
    pins._path().write_text(text, encoding="utf-8")
    assert pins.saved() is None


def test_the_real_strategy_pins_nothing_where_the_system_reads_no_certificates(monkeypatch, tmp_path):
    monkeypatch.setattr(companion.code_signing.pinned, "SUPPORTED", False)
    assert CompanionPin(home=lambda: tmp_path).caller(APP) == Caller(APP, enforced=False)


APP_PID, OTHER_PID, STARTED = 4100, 4200, 1_700_000_000.25


def _real_strategy(monkeypatch, tmp_path, started_now=lambda pid: STARTED):
    """The real strategy with codesign stood in for: the app's RUNNING code is pid APP_PID; every target asked is kept."""
    asked = []

    def pin_of(target):
        asked.append(target)
        return COMPANION if target == str(APP_PID) else None

    monkeypatch.setattr(companion.code_signing.pinned, "SUPPORTED", True)
    monkeypatch.setattr(companion.code_signing.pinned, "pin_of", pin_of)
    pinned = companion.code_signing.pinned
    monkeypatch.setattr(pinned, "verdict", lambda target, pin: pinned.HOLDS if target == str(APP_PID) and pin == COMPANION
                        else pinned.OTHER)
    return CompanionPin(home=lambda: tmp_path), asked, started_now


def test_the_real_strategy_judges_the_running_process_by_its_pid_never_only_the_file(monkeypatch, tmp_path):
    """The security review, AO1: a file replaced after the app started, or other code running under the app's path,
    is not the app. codesign is asked about the pid, whose running code it judges."""
    pins, asked, started_of = _real_strategy(monkeypatch, tmp_path)
    assert pins.caller(APP, APP_PID, STARTED, started_of) == Caller(APP, True, COMPANION, None)   # nothing pinned yet
    assert asked == [str(APP_PID)]
    pins.save(COMPANION)
    assert pins.caller(APP, APP_PID, STARTED, started_of).holds is True
    assert pins.caller(APP, OTHER_PID, STARTED, started_of).holds is False   # the app's path, another process's code


@pytest.mark.parametrize("pid, started, started_of", [
    (APP_PID, STARTED, lambda pid: STARTED + 5),   # the pid was reused while it was checked
    (APP_PID, None, lambda pid: STARTED),          # its start time could not be read
    (0, STARTED, lambda pid: STARTED),             # no process could be told
    (APP_PID, STARTED, None),                      # nothing to read it again with
])
def test_the_real_strategy_trusts_nothing_it_could_not_pin_to_one_process(monkeypatch, tmp_path, pid, started, started_of):
    pins, _asked, _ = _real_strategy(monkeypatch, tmp_path)
    pins.save(COMPANION)
    assert pins.caller(APP, pid, started, started_of) == Caller(APP, enforced=True)


# ------------------------------------------------------------- the dashboard's side

def test_the_dashboard_records_a_refused_program_high(monkeypatch, pins):
    from fastapi import FastAPI

    from plugins.blackbox import audit
    from plugins.blackbox.dashboard import approval_routes
    recorded = []
    monkeypatch.setattr(audit, "record", lambda **entry: recorded.append(entry))
    store = Approvals(companion=pins)
    approval_routes.register(FastAPI(), store=store)
    store.companion.alarm(OTHER, "an answer from a program that is not the pinned companion app")
    [entry] = recorded
    assert entry["findings"][0]["severity"] == "high" and entry["detail"]["program"] == OTHER


@pytest.mark.parametrize("asker, program", [
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion"}, APP),
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion", "agent": "claude-code"}, ""),
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion", "read": False}, ""),
    ({"pid": 41, "program": APP + "/Contents/MacOS/Companion", "automated": "DYLD_INSERT_LIBRARIES"}, ""),
    ({"pid": 0, "program": ""}, ""),
])
def test_the_dashboard_checks_the_program_behind_the_connection_and_never_an_agents(monkeypatch, pins, asker, program):
    """An agent's process (or one whose parents could not be read) is checked as no program at all (DEC-314)."""
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.agent_hooks import Asker
    from plugins.blackbox.dashboard import approval_routes, session_gate
    fields = {"signer": "", "agent": "", **asker}
    monkeypatch.setattr(session_gate, "asker_of", lambda _request: Asker(**fields))
    monkeypatch.setattr(agent_hooks, "process_started", lambda pid: STARTED)
    assert approval_routes._caller(object(), Approvals(companion=pins)).program == program


def test_the_shared_check_pins_the_start_time_the_lookup_read_not_a_later_one(monkeypatch, pins):
    """The security review, AO3: the start time handed to the pin check is the asker's own, read with its pid."""
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.agent_hooks import Asker
    from plugins.blackbox.dashboard import approval_routes
    seen = []
    pins.caller = lambda program, pid=0, started=None, started_of=None: seen.append(started) or Caller(program, True)
    monkeypatch.setattr(agent_hooks, "process_started", lambda pid: STARTED + 99)   # what a later read would say
    asker = Asker(41, APP + "/Contents/MacOS/Companion", "", "", started=STARTED)
    approval_routes.companion_caller(asker, Approvals(companion=pins))
    assert seen == [STARTED]
