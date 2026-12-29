"""Each shield's settings form and its write in v1 (the companion-app gaps: a shield's switch and its settings), on the
real dashboard app and the real settings store (a temp home), judged by the same approvals judge as the dashboard's
Save. Contracts:

* the form and the write are the OWNER's: an agent is refused both; an unknown shield is not_found;
* the form is what Settings draws: the shield's fields in order (the engage switch first), each with its kind, label,
  help, options and pattern, and the saved values (the switch and each option's chosen ids or lines);
* a change that tightens (switching a shield on, blocking one more host) applies at once and the form answers it;
* a change that turns protection down (switching a shield off, allowing one more host) is held for the person (428),
  nothing is saved, and the same change applies once after their confirmation;
* a value for a key the shield's form does not have (or for the switch) is refused (400), nothing saved.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

FORM = "/api/v1/shields/network-shield/settings"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _get(v1, path=FORM):
    as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


def _post(v1, body, path=FORM):
    as_plain_program(v1)
    return v1.client.post(path, headers={"X-Blackbox-Token": v1.bearer}, json=body)


def _values(form) -> dict:
    return {row["key"]: row["values"] for row in form["values"]}


def test_an_agent_is_refused_the_form_and_its_write_and_an_unknown_shield_is_not_found(v1):
    as_agent(v1)
    assert v1.client.get(FORM).status_code == 403
    assert v1.client.post(FORM, json={"enabled": True}).status_code == 403
    assert _get(v1, "/api/v1/shields/no-such-shield/settings").status_code == 404
    assert _post(v1, {"enabled": True}, "/api/v1/shields/no-such-shield/settings").status_code == 404


def test_the_form_is_what_settings_draws(v1):
    answer = _get(v1)
    assert answer.status_code == 200, answer.text
    form = answer.json()
    assert form["id"] == "network-shield" and form["enabled"] is False
    fields = {field["key"]: field for field in form["fields"]}
    assert form["fields"][0]["key"] == "enabled" and form["fields"][0]["kind"] == "toggle"
    assert fields["protections"]["kind"] == "multi-pick" and fields["protections"]["label"] == "Protections"
    assert {option["id"] for option in fields["protections"]["options"]} >= {"dns", "lockdown"}
    assert all(set(option) == {"id", "name", "status", "logo", "note"} for option in fields["protections"]["options"])
    assert fields["allow"]["kind"] == "lines" and fields["allow"]["pattern"]
    assert set(_values(form)) <= set(fields) - {"enabled"}


def test_a_change_that_tightens_applies_at_once(v1):
    done = _post(v1, {"enabled": True, "values": [{"key": "block", "values": ["bad.example"]}]})
    assert done.status_code == 200, done.text
    assert done.json()["enabled"] is True and _values(done.json())["block"] == ["bad.example"]
    assert _get(v1).json()["enabled"] is True


@pytest.mark.parametrize("body", [{"enabled": False}, {"values": [{"key": "allow", "values": ["any.example"]}]}])
def test_a_change_that_turns_protection_down_waits_for_the_person_then_applies_once(v1, body):
    approvals = load_blackbox("approvals")
    assert _post(v1, {"enabled": True}).status_code == 200
    before = _get(v1).json()
    held = _post(v1, body)
    assert held.status_code == 428, held.text
    assert _get(v1).json() == before   # nothing saved while it waits
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _post(v1, body)
    assert done.status_code == 200, done.text
    form = done.json()
    if "enabled" in body:
        assert form["enabled"] is False
    else:
        assert form["enabled"] is True and _values(form)["allow"] == ["any.example"]


@pytest.mark.parametrize("values", [[{"key": "nothing-like-it", "values": ["x"]}], [{"key": "enabled", "values": []}]])
def test_a_value_for_a_key_the_form_does_not_have_is_refused(v1, values):
    before = _get(v1).json()
    refused = _post(v1, {"values": values})
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "invalid_request"
    assert _get(v1).json() == before


def test_a_shield_whose_settings_can_not_be_read_says_so_in_its_form(v1, monkeypatch):
    import dataclasses
    entry = load_blackbox("shields")
    real = entry.all_shields()

    def broken():
        raise OSError("unreadable")
    monkeypatch.setattr(entry, "all_shields", lambda: tuple(dataclasses.replace(shield, mode=broken)
                                                            if shield.id == "network-shield" else shield for shield in real))
    form = _get(v1).json()
    [said] = [problem for problem in form["problems"] if "could not be read" in problem]
    assert form["enabled"] is False and "keeps protecting" in said and "off" not in said   # it never runs as off
