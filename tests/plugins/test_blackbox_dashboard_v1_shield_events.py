"""A shield's events through v1 (the shields screen, design §18; DEC-290, privacy review R5). Contracts:

* ``GET /api/v1/shields/{id}/events`` serves the shield's local events report, owner only, newest first; an unknown
  shield is 404;
* a LIST never carries the person's request: ``asked`` is always "", and an event that has one (Trader Shield's) is
  served without its story. Since R5 (1.9.2) no story quotes the request; the list drops it anyway, never trusting a
  story's text. Proven with a marker request: it is nowhere in the list's JSON, ``facts`` and ``timeline`` included;
* an event with no request keeps its story (File Shield's, Network Shield's).
"""

from __future__ import annotations

import dataclasses
import json

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

MARKER = "MARKER-the-persons-own-request-7f3a"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _events(monkeypatch):
    """A Trader-style event whose story Trader's OWN prose builder writes with the request in it, and a File Shield
    event with no request."""
    contract, trader = load_blackbox("shields.contract"), load_blackbox("shields.trader.events")
    session = contract.SessionSummary(id="s1", agent="claude-code", model="m", start="", end="", status="", steps=2)
    asked = contract.ShieldEvent(ts=2.0, identifier="trader-seed", title="A wallet seed was read", severity="high",
                                 outcome="blocked", tool="Read", command="cat ~/wallet/seed.txt", asked=MARKER, logo="",
                                 story="", session=session,
                                 facts=(contract.EventFact("Tool", "Read"), contract.EventFact("Rule", "trader-seed", True)),
                                 timeline=(contract.TimelineStep(type="tool", ts=1.0, tool="Read", label="read ~/wallet/seed.txt",
                                                                 this=True),))
    asked = dataclasses.replace(asked, story=trader._story(asked, "seed", "seed.txt", True, []))
    assert MARKER not in asked.story   # R5 (1.9.2): the request lives in `asked` alone, the story never quotes it
    plain = contract.ShieldEvent(ts=1.0, identifier="files:protected-read", title="A protected file was read",
                                 severity="high", outcome="blocked", tool="Read", command="", asked="", logo="",
                                 story="<b>codex</b> tried to read <b>~/.ssh/id_ed25519</b>", session=session)
    shields = load_blackbox("shields")
    monkeypatch.setattr(shields, "events", lambda shield_id: [asked, plain] if shield_id == "trader" else [])
    return asked, plain


def test_a_list_never_carries_the_persons_request_anywhere(v1, monkeypatch):
    _events(monkeypatch)
    as_plain_program(v1)
    answer = v1.client.get("/api/v1/shields/trader/events", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200 and MARKER not in answer.text   # facts and timeline included
    first, second = answer.json()["items"]
    assert first["asked"] == "" and first["story"] == ""   # no story rather than a quote stripped out of it
    assert [fact["label"] for fact in first["facts"]] == ["Tool", "Rule"] and first["timeline"][0]["this"] is True
    assert second["story"] == "<b>codex</b> tried to read <b>~/.ssh/id_ed25519</b>"   # no request: its story stays


def test_an_unknown_shield_is_not_found_and_an_agent_is_refused(v1, monkeypatch):
    _events(monkeypatch)
    as_plain_program(v1)
    assert v1.client.get("/api/v1/shields/no-such-shield/events", headers={"X-Blackbox-Token": v1.bearer}).status_code == 404
    as_agent(v1)
    assert v1.client.get("/api/v1/shields/trader/events").status_code == 403


def test_an_event_is_cleaned_as_the_dashboards_list_cleans_it(v1, monkeypatch):
    """BB-135: v1 served a shield's event with none of the old list's cleaning: a control character in any text, a
    story past the cap, a logo that points elsewhere and an identifier with hidden characters all went out as written."""
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id="s\x1b[2J1", agent="claude\x07-code", model="m", start="", end="", status="",
                                      steps=1)
    raw = contract.ShieldEvent(ts=1.0, identifier="files:protected\u200b-read\x00", title="A protected \x1b[31mfile",
                               severity="high", outcome="blocked", tool="Re\x08ad", command="cat\x1b]0;x\x07 a",
                               asked="", logo="https://elsewhere.example/x.png", story="s" * 9000, session=session,
                               what_to_do=("Remove\x1b[0m it",),
                               facts=(contract.EventFact("To\x1bol", "Re\x00ad"),),
                               timeline=(contract.TimelineStep(type="tool", ts=1.0, tool="R\x1bead", label="re\x07ad",
                                                               result="ok\x1b[0m", this=True),))
    monkeypatch.setattr(load_blackbox("shields"), "events", lambda shield_id: [raw] if shield_id == "file-shield" else [])
    as_plain_program(v1)
    item, = v1.client.get("/api/v1/shields/file-shield/events", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    text = json.dumps(item)
    assert not any(code in text for code in ("\\u001b", "\\u0007", "\\u0000", "\\b", "\\u200b"))
    assert len(item["story"]) <= 8000 and item["logo"] == ""
    assert item["identifier"] == "files:protected-read" and item["title"].startswith("A protected ")
