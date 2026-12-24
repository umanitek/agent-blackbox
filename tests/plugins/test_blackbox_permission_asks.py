"""The person answers an agent's permission request where they are: the dashboard's Security page, a companion app or a
notification (DEC-257, part 2 of the 1.9.1 everyday sandbox).

Every client reads ONE description of a request (``permission-requests``) and answers through ONE route
(``permission-answer``), so the words and the rules are the engine's, never a client's:

* each request lists its answers with the words a person reads: Allow once, Allow for <agent>, Allow for every
  agent, Deny; which one is the default (this agent type); and whether the answer can be kept to its project;
* the Security page draws the requests waiting, posts the answer chosen (kept to the project only when the person
  picks that), and says a held allow waits for their confirmation (the approval gate).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _v1_card import CATALOGUE, asks_answers, catalogue_answer

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import api, sandbox
from plugins.blackbox.shields.files.sandbox.permissions import requests

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("security_page_render.mjs")
NODE = shutil.which("node")
SETTINGS = {"mode": "audit", "block_severity": "high", "severity_order": ["info", "low", "medium", "high", "critical"],
            "categories": {}, "category_labels": {}}


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    requests.reset()
    yield state
    requests.reset()


def _waiting():
    requests.raise_request("open-apps", "claude-code", "s-1", "~/shop", "Opening files in apps")
    return api.API.reads["permission-requests"](None, {})


def test_a_request_lists_its_answers_in_a_persons_words_with_the_default_and_the_project_choice():
    [row] = _waiting()["requests"]
    assert [(each["choice"], each["label"]) for each in row["answers"]] == [
        ("once", "Allow once"), ("agent", "Allow for Claude Code"), ("all", "Allow for every agent"), ("keep-blocked", "Deny")]
    assert row["default"] == "agent" and row["project_choice"] == "~/shop"


def test_a_request_from_an_unknown_agent_offers_no_answer_for_its_agent_type():
    requests.raise_request("open-apps", "", "s-2", "", "Opening files in apps")
    [row] = api.API.reads["permission-requests"](None, {})["requests"]
    assert "agent" not in [each["choice"] for each in row["answers"]] and row["default"] == "once" and row["project_choice"] == ""


def _render(tmp_path: Path, fixture: dict) -> dict:
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    done = subprocess.run([NODE, str(RENDER), str(STATIC), str(path)], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    drawn = json.loads(done.stdout)
    assert drawn["errors"] == []
    return drawn


def _fixture(waiting: dict, actions: list, post: dict | None = None) -> dict:
    view = api.API.reads["permissions"](None, {})
    # the card reads and answers through v1 (DEC-302): the catalogue and the asks, built from File Shield's real views
    return {"answers": [["/api/settings", SETTINGS], [CATALOGUE, catalogue_answer(view)], *asks_answers(waiting)],
            "post": post or {}, "actions": actions}


def _answer_url(waiting: dict) -> str:
    return f"/api/v1/asks/{waiting['requests'][0]['id']}/answer"


@pytest.mark.skipif(NODE is None, reason="node draws the page")
def test_the_page_shows_what_waits_and_posts_the_answer_for_this_agent_type(tmp_path):
    waiting = _waiting()
    drawn = _render(tmp_path, _fixture(waiting, [["click", "sec-asks", "Allow for Claude Code"]]))
    text = "\n".join(drawn["hosts"]["sec-asks"])
    assert "Claude Code in ~/shop wants to use Opening files in apps." in text
    assert all(label in text for label in ("Allow once", "Allow for Claude Code", "Allow for every agent", "Deny"))
    url, body = drawn["posts"][0]
    assert url == _answer_url(waiting) and body == {"answer": "agent", "project": False}


@pytest.mark.skipif(NODE is None, reason="node draws the page")
def test_the_page_keeps_an_answer_to_the_project_only_when_the_person_picks_it(tmp_path):
    waiting = _waiting()
    drawn = _render(tmp_path, _fixture(waiting, [["change", "sec-asks", "project"], ["click", "sec-asks", "Allow for every agent"]]))
    url, body = drawn["posts"][0]
    assert url == _answer_url(waiting) and body == {"answer": "all", "project": True}


@pytest.mark.skipif(NODE is None, reason="node draws the page")
def test_a_held_allow_says_it_waits_for_the_persons_confirmation(tmp_path):
    waiting = _waiting()
    held = {"ok": False, "approval": {"id": "a" * 24, "reasons": ["Let Claude Code use Opening files in apps in every project from now on"]}}
    drawn = _render(tmp_path, _fixture(waiting, [["click", "sec-asks", "Allow for Claude Code"]],
                                       {_answer_url(waiting): [428, held]}))
    note = "\n".join(drawn["hosts"]["sec-perm-note"])
    assert "Waiting for your approval" in note and "every project" in note


# -- a notification's buttons bring the person to the request ---------------------------------------------------------
# The notifier shows Allow… and Deny… on a permission request; either opens the Security page at it
# (``/security#ask=<id>&answer=<choice>``). The page marks that request and the answer the button named, and posts
# NOTHING by itself: the person's click on the page answers, through the same gate (a notification holds no proof).

@pytest.mark.skipif(NODE is None, reason="node draws the page")
def test_a_notifications_link_marks_its_request_and_answer_and_posts_nothing(tmp_path):
    waiting = _waiting()
    ask = waiting["requests"][0]["id"]
    fixture = {**_fixture(waiting, []), "hash": f"#ask={ask}&answer=keep-blocked"}
    drawn = _render(tmp_path, fixture)
    outline = drawn["hosts"]["sec-asks"]
    assert any(line.lstrip().startswith("div.row.ask.focus") for line in outline), outline
    assert any("button.primary Deny" in line for line in outline) and not any("button.primary Allow" in line for line in outline)
    assert drawn["posts"] == []


@pytest.mark.skipif(NODE is None, reason="node draws the page")
def test_the_page_shows_the_one_summary_of_a_permission_blackbox_stopped_asking_about(tmp_path):
    held = {"requests": [], "held_back": [{"agent": "claude-code", "permission": "keychain-items", "asked": 14,
                                           "text": "Claude Code asked for 14 Other tools' keychain items; Blackbox stopped asking."}]}
    drawn = _render(tmp_path, _fixture(held, []))
    assert "Claude Code asked for 14 Other tools' keychain items" in "\n".join(drawn["hosts"]["sec-asks"])
