"""Whether the text of the person's prompts is kept, read on v1 as the agents screen shows it (a companion app's
Agents screen on the engine SDK, DEC-298).

The old read is ``GET /api/agent-instances/prompt-text`` (``agent_hooks.prompt_text.status``): ``recording`` (the
switch), ``days`` (how long history is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the
switch last changed, 0 = never) and ``statement`` (the state in one sentence). The switch itself is changed through
the settings (``agent_activity.record_prompt_text``, already on v1: turning it on waits for the person). Contracts:

* ``agents.prompt_text`` (``GET /api/v1/agents/prompt-text``) answers exactly those five, never a prompt's text;
* once the person turned recording on it says so and since when; once off again, it says how many entries still hold
  text;
* it is the owner's: an agent is refused.
"""

from __future__ import annotations

import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

STATE = "/api/v1/agents/prompt-text"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _state(v1):
    answer = v1.client.get(STATE, headers=_owner(v1))
    assert answer.status_code == 200, answer.json()
    return answer.json()


def _record(v1, on):
    change = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"record_prompt_text": on})
    if change.status_code == 428:   # turning recording on waits for the person
        assert load_blackbox("approvals").STORE.approve_confirmed(change.json()["approval"]["id"])
        change = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"record_prompt_text": on})
    assert change.status_code == 200, change.json()


def test_by_default_nothing_is_recorded_and_the_state_says_so(v1):
    assert _state(v1) == {"recording": False, "days": 30, "stored": 0, "since": 0.0,
                          "statement": "Prompt text: not recorded."}


def test_once_turned_on_it_says_so_and_since_when(v1):
    before = time.time()
    _record(v1, True)
    state = _state(v1)
    assert (state["recording"], state["days"]) == (True, 30) and state["since"] >= before
    assert state["statement"] == "Prompt text: recorded on this Mac, kept 30 days."


def test_once_off_again_it_counts_the_entries_that_still_hold_text_and_never_shows_one(v1):
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    _record(v1, True)
    instances.store.append_action("claude-code:aaaaaaaaaaaaaaaa",
                                  model.Action(ts=time.time(), kind="prompt", what="a prompt", text="my own words"), 0)
    _record(v1, False)
    state = _state(v1)
    assert (state["recording"], state["stored"]) == (False, 1)
    assert state["statement"] == "Prompt text: not recorded. 1 earlier entry still holds text until deleted."
    assert "my own words" not in repr(state)


def test_an_agent_is_refused_the_state(v1):
    as_agent(v1)
    assert v1.client.get(STATE).status_code == 403
