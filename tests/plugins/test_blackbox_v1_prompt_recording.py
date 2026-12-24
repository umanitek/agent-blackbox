"""The person's prompt-recording switch through v1: whether Blackbox keeps the text of their prompts, and for how long
(engine SDK M2, the agents screen's settings; DEC-290's kept prompts are read only while it is on).

The agents screen saves ``agent_activity.record_prompt_text`` and ``history_days`` through ``/api/settings``; v1 had
neither. This is NOT DEC-290's conversation-text switch
(who may READ kept text): this one decides whether it is recorded at all. Contracts, through the real approvals judge:
- the v1 settings carry ``record_prompt_text`` and ``history_days``;
- turning recording ON waits for the person (a privacy change, said in plain words); turning it OFF applies at once;
- a new retention applies at once, and one out of range (1–365 days) is refused.
Red on fd7e6ce013.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _settings(v1):
    return v1.client.get("/api/v1/settings", headers=_owner(v1)).json()


def _set(v1, **change):
    return v1.client.post("/api/v1/settings", headers=_owner(v1), json=change)


def test_the_settings_say_whether_prompts_are_recorded_and_for_how_long(v1):
    view = _settings(v1)
    assert (view["record_prompt_text"], view["history_days"]) == (False, 30)


def test_turning_recording_on_waits_for_the_person_and_off_applies_at_once(v1):
    approvals = load_blackbox("approvals")
    held = _set(v1, record_prompt_text=True)
    assert held.status_code == 428, held.text
    assert any("keeping the text of the prompts" in reason for reason in held.json()["approval"]["reasons"])
    assert _settings(v1)["record_prompt_text"] is False   # not before the person says yes
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _set(v1, record_prompt_text=True).status_code == 200 and _settings(v1)["record_prompt_text"] is True
    off = _set(v1, record_prompt_text=False)
    assert off.status_code == 200 and off.json()["record_prompt_text"] is False


def test_a_retention_applies_at_once_and_one_out_of_range_is_refused(v1):
    assert _set(v1, history_days=7).json()["history_days"] == 7
    assert _set(v1, history_days=0).status_code == 400
    assert _settings(v1)["history_days"] == 7
