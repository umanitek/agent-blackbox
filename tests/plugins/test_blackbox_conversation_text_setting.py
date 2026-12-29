"""The person's switch for conversation text through v1 (DEC-290 S2, design §16.2; privacy review R1 and R2; DEC-299), on
the real dashboard app with the real approvals judge and store. Contracts:

* nothing saved is ``off``; the switch is read through v1's settings;
* a step up (off → this-dashboard → on) waits for the person, asked in EXACTLY the privacy review's words for what it opens; turning
  ``on`` again asks again (it renews the 24 hours); any step down applies at once;
* ``on`` is stamped by the writer to last 24 hours, never by the caller (a caller's ``on_until`` is refused);
* the ONE gate (``conversation.serving``) answers "on" only while ``0 < on_until - now <= 24 h``; otherwise a readable
  replaced ``this-dashboard``, else ``off`` — every value that is not that is tested (LES-159);
* every change is kept in the section's consent history (when, from, to).
"""

from __future__ import annotations

import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

DAY = 24 * 60 * 60


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _set(v1, value):
    return v1.client.post("/api/v1/settings", headers=_owner(v1), json={"conversation_text": value})


def _settings(v1):
    return v1.client.get("/api/v1/settings", headers=_owner(v1)).json()


def _saved():
    return load_blackbox("kernel.config").raw_section("conversation_text") or {}


def _history():
    stamped = load_blackbox("kernel.config").raw_section("conversation_text_stamp") or {}
    return [(row["from"], row["to"]) for row in stamped.get("history") or ()]


def test_nothing_saved_is_off(v1):
    assert _settings(v1)["conversation_text"] == "off" and _settings(v1)["conversation_text_until"] is None


def test_on_waits_for_the_person_in_the_privacy_reviews_words_then_lasts_24_hours_and_is_recorded(v1):
    conversation, approvals = load_blackbox("engine.conversation"), load_blackbox("approvals")
    held = _set(v1, "on")
    assert held.status_code == 428 and held.json()["approval"]["reasons"] == [conversation.WORDS["on"]]
    assert _settings(v1)["conversation_text"] == "off"   # nothing changes while it waits
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    before = time.time()
    applied = _set(v1, "on")
    assert applied.status_code == 200 and applied.json()["conversation_text"] == "on"
    assert before + DAY - 5 <= applied.json()["conversation_text_until"] <= time.time() + DAY
    assert _history() == [("off", "on")]
    again = _set(v1, "on")
    assert again.status_code == 428   # renewing the 24 hours asks again


def test_a_step_down_applies_at_once_and_is_recorded_too(v1):
    approvals = load_blackbox("approvals")
    held = _set(v1, "this-dashboard")
    assert held.json()["approval"]["reasons"] == [load_blackbox("engine.conversation").WORDS["this-dashboard"]]
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _set(v1, "this-dashboard").status_code == 200
    down = _set(v1, "off")
    assert down.status_code == 200 and down.json()["conversation_text"] == "off"
    assert _history() == [("off", "this-dashboard"), ("this-dashboard", "off")]


@pytest.mark.parametrize("body", [{"conversation_text": "sometimes"}, {"conversation_text": 1}])
def test_a_word_the_switch_does_not_know_is_refused(v1, body):
    answer = v1.client.post("/api/v1/settings", headers=_owner(v1), json=body)
    assert answer.status_code == 400 and _saved() == {}


def test_a_caller_never_chooses_its_own_end_time(v1):
    """The end time and the consent history are stamped by Blackbox after an approved change (LES-228: no clock inside
    what the person confirms): a caller's on_until is refused in the switch, and the stamp section refuses every write
    but Blackbox's own — through the settings writer as any page or program would send it."""
    conversation, settings = load_blackbox("engine.conversation"), load_blackbox("kernel.settings")
    errors: list[str] = []
    assert conversation.validate({"serve": "on", "on_until": time.time() + 365 * DAY}, errors) == {} and errors
    forged = settings.write_settings({"conversation_text_stamp": {"on_until": time.time() + DAY, "history": []}})
    assert forged["ok"] is False and load_blackbox("kernel.config").raw_section("conversation_text_stamp") in (None, {})


def test_the_same_change_digests_the_same_so_its_approval_matches_when_sent_again():
    """What the approvals judge digests is the switch section alone, with no clock in it."""
    conversation = load_blackbox("engine.conversation")
    assert conversation.validate({"serve": "on"}, []) == conversation.validate({"serve": "on"}, [])


NOW = 1_800_000_000.0


@pytest.mark.parametrize("saved, served", [
    ({"serve": "on", "on_until": NOW + DAY}, "on"),                           # the full 24 hours: still on
    ({"serve": "on", "on_until": NOW + 60}, "on"),
    ({"serve": "on", "on_until": NOW - 1}, "off"),                            # ended
    ({"serve": "on", "on_until": NOW - 1, "replaced": "this-dashboard"}, "this-dashboard"),   # back to what it replaced
    ({"serve": "on", "on_until": NOW + DAY + 1}, "off"),                      # more than 24 h ahead: an edited date
    ({"serve": "on", "on_until": NOW + 365 * DAY, "replaced": "this-dashboard"}, "this-dashboard"),
    ({"serve": "on", "on_until": "tomorrow"}, "off"),                         # unreadable
    ({"serve": "on", "on_until": True}, "off"),
    ({"serve": "on"}, "off"),                                                 # no end: never on
    ({"serve": "on", "on_until": NOW - 1, "replaced": "on"}, "off"),          # a replaced value that is not one
    ({"serve": "this-dashboard"}, "this-dashboard"),                          # does not expire
    ({"serve": "always"}, "off"),
    ({}, "off"),
    ("not a section", "off"),
])
def test_the_one_gate_answers_on_only_within_its_24_hours(monkeypatch, saved, served):
    setting = load_blackbox("engine.conversation.setting")
    sections = {setting.SECTION: {k: v for k, v in saved.items() if k != "on_until"} if isinstance(saved, dict) else saved,
                setting.STAMP_SECTION: {"on_until": saved["on_until"]} if isinstance(saved, dict) and "on_until" in saved else {}}
    monkeypatch.setattr(setting.config, "raw_section", lambda name: sections.get(name))
    assert setting.serving(now=NOW) == served
