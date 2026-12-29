"""A shield's events through v1 carry the Playground's tests, marked, to the owner only (a companion app's move onto
the engine SDK v1, contract item 8, DEC-298). Contracts:

* while sandbox mode is on, ``GET /api/v1/shields/{id}/events`` serves the owner the shield's report read from the
  sandbox's own logs (the Playground's tests, ``audit.sandbox_run``) merged with the real one, newest first, each test
  marked ``sandbox: true`` and every real event ``sandbox: false`` — the old page's list (``dashboard.shields_routes``
  ``events_payload``: ``"sandbox": True`` on each test row, the page's SANDBOX tag);
* sandbox mode off, no test event is served (the old list reads them only then);
* a test event is cleaned and capped as a real one is, and never carries the person's request;
* an agent is refused the list, and the engine's list for any other reader (``Engine.shield_events`` without
  ``playground``) never holds a test event;
* the one-event read (``GET /api/v1/shields/{id}/event?event=``) finds a test event by the id the list gave it, for
  the owner while sandbox mode is on, whole and marked ``sandbox``, its audit row in the real log; sandbox mode off,
  the same id is 404, and the engine's read for any other reader (without ``playground``) never finds one.
"""

from __future__ import annotations

import json

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

MARKER = "MARKER-a-playground-request-41c2"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _event(ts, identifier, *, asked="", story="a story"):
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id="s1", agent="claude-code", model="m", start="", end="", status="", steps=1)
    return contract.ShieldEvent(ts=ts, identifier=identifier, title=identifier, severity="high", outcome="blocked",
                                tool="Read", command="", asked=asked, logo="", story=story, session=session)


def _reports(monkeypatch, real, tests):
    """``shields.events`` answers *tests* inside ``audit.sandbox_run`` (the sandbox's own logs) and *real* outside."""
    audit = load_blackbox("audit")
    monkeypatch.setattr(load_blackbox("shields"), "events",
                        lambda shield_id: list(tests if audit.in_sandbox_run() else real) if shield_id == "trader" else [])


def _serving_on(monkeypatch):
    # WHY a fresh repeat table: a repeat read within the hour is counted, not written again (the read's design).
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "_seen", {})
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: "on")


def _one(v1, event):
    return v1.client.get(f"/api/v1/shields/trader/event?event={event}", headers={"X-Blackbox-Token": v1.bearer})


def _real_audit_rows():
    """The conversation-text read rows of the REAL audit log (``audit.jsonl``, never the sandbox's)."""
    path = load_blackbox("kernel.constants").blackbox_home() / "audit.jsonl"
    rows = map(json.loads, path.read_text(encoding="utf-8").splitlines()) if path.exists() else ()
    return [row for row in rows if row.get("event") == "sdk.conversation_read"]


def _list(v1):
    answer = v1.client.get("/api/v1/shields/trader/events", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200
    return answer.json()


def test_the_owner_sees_the_playgrounds_tests_marked_in_time_order_with_the_real_events(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[_event(3.0, "real-new"), _event(1.0, "real-old")], tests=[_event(2.0, "test-one")])
    as_plain_program(v1)
    page = _list(v1)
    assert [(item["identifier"], item["sandbox"]) for item in page["items"]] == [
        ("real-new", False), ("test-one", True), ("real-old", False)]
    assert page["next_cursor"] is None


def test_with_sandbox_mode_off_no_test_event_is_served_and_a_real_one_is_unmarked(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "false")
    _reports(monkeypatch, real=[_event(3.0, "real-new")], tests=[_event(2.0, "test-one")])
    as_plain_program(v1)
    assert [(item["identifier"], item["sandbox"]) for item in _list(v1)["items"]] == [("real-new", False)]


def test_a_test_event_is_cleaned_and_capped_and_never_carries_the_request(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[], tests=[_event(2.0, "test\u200b-asked\x00", asked=MARKER, story=f"you asked {MARKER}"),
                                          _event(1.0, "test-long", story="s" * 9000)])
    as_plain_program(v1)
    page = _list(v1)
    asked, long = page["items"]
    assert MARKER not in json.dumps(page) and asked["asked"] == "" and asked["story"] == ""
    assert asked["identifier"] == "test-asked" and len(long["story"]) <= 8000
    assert asked["sandbox"] is True and long["sandbox"] is True


def test_an_agent_never_sees_a_test_event(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[_event(3.0, "real-new")], tests=[_event(2.0, "test-one")])
    as_agent(v1)
    answer = v1.client.get("/api/v1/shields/trader/events")
    assert answer.status_code == 403 and "test-one" not in answer.text
    # The engine's list for any reader but the owner's route holds no test event: the default leaves them out.
    listed = v1.app.state.engine.shield_events("trader")
    assert [(each.identifier, each.sandbox) for each in listed] == [("real-new", False)]


def test_the_owner_reads_a_test_event_whole_by_its_listed_id_while_sandbox_mode_is_on(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[_event(3.0, "real-new")], tests=[_event(2.0, "test-one", asked=MARKER)])
    _serving_on(monkeypatch)
    as_plain_program(v1)
    listed = {item["identifier"]: item["event_id"] for item in _list(v1)["items"]}
    answer = _one(v1, listed["test-one"])
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["identifier"] == "test-one" and body["sandbox"] is True and body["asked"] == MARKER
    audited = [(row["detail"]["kind"], row["detail"]["event"]) for row in _real_audit_rows()]
    assert audited == [("shield-event", listed["test-one"])]
    # A real event is still read, unmarked.
    real = _one(v1, listed["real-new"]).json()
    assert real["identifier"] == "real-new" and real["sandbox"] is False


def test_with_sandbox_mode_off_a_test_events_id_is_not_found(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[], tests=[_event(2.0, "test-one", asked=MARKER)])
    _serving_on(monkeypatch)
    as_plain_program(v1)
    event_id = _list(v1)["items"][0]["event_id"]
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "false")
    answer = _one(v1, event_id)
    assert answer.status_code == 404 and MARKER not in answer.text


def test_the_engines_one_event_read_for_any_other_reader_never_finds_a_test_event(v1, monkeypatch):
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    _reports(monkeypatch, real=[], tests=[_event(2.0, "test-one", asked=MARKER)])
    _serving_on(monkeypatch)
    as_plain_program(v1)
    event_id = _list(v1)["items"][0]["event_id"]
    conversation = load_blackbox("engine.conversation")
    asker = conversation.Asker(verified=True, dashboard_page=False, program="/usr/bin/python3", pid=4243)
    with pytest.raises(conversation.Refused) as refused:
        conversation.shield_event("trader", event_id, asker=asker)
    assert refused.value.status == 404


def test_a_test_event_says_it_is_a_playground_test_in_its_title_and_story(v1, monkeypatch):
    """Final round 2026-12-25: a Playground test in the Trader Shield window read "In an agent session, your agent tried
    to…", a real agent's words. Every test event says it is one, in the list and in the one-event read; real events
    are unchanged."""
    monkeypatch.setenv("BLACKBOX_COMMUNITY_SANDBOX", "true")
    story = "In an agent session, your agent tried to run a terminal command that would have handled a seed phrase."
    _reports(monkeypatch, real=[_event(3.0, "real-new", story=story)], tests=[_event(2.0, "test-one", story=story)])
    _serving_on(monkeypatch)
    as_plain_program(v1)
    items = {item["identifier"]: item for item in _list(v1)["items"]}
    test, real = items["test-one"], items["real-new"]
    assert test["title"].startswith("Playground test: ") and test["story"].startswith("<b>A Playground test")
    assert real["title"] == "real-new" and real["story"] == story
    whole = _one(v1, test["event_id"]).json()
    assert whole["title"].startswith("Playground test: ") and whole["story"].startswith("<b>A Playground test")
