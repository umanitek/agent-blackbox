"""The dashboard's shield events report sends the person's request (``asked``) only as the conversation-text switch
allows (DEC-290's one gate, ``engine.conversation``; the security review: the old events route skipped it).

``GET /api/shields/{id}/events`` (dashboard/shields_routes) answers each event of a shield's report, and Trader
Shield's carry ``asked``: the request in the conversation just before the agent acted, the person's own words (its
story never quotes it, R5). The route sent it to any token holder whatever the switch said, and no read was audited,
while v1's one-event read (``engine.conversation.shield_event``) checks the switch and audits first. Contracts, as the
old activity reads keep them (``dashboard.activity_routes.shown``):

* switch ``off``: no event carries its request, and no conversation-read audit row is written; every event is still
  there with its story, facts and timeline;
* ``this-dashboard`` or ``on``: Blackbox's own page (a paired browser) gets it, after the conversation-read audit row
  (the route and how many events it served, never the request): when that row can not be written, it is not served;
* any other holder of the session token gets none, even with ``on``.
"""

from __future__ import annotations

import dataclasses
import json

import pytest

from plugins.blackbox import audit, shields
from plugins.blackbox.dashboard import server, session_gate
from plugins.blackbox.engine.conversation import read as conversation_read, setting as conversation_setting
from plugins.blackbox.shields import contract

MARKER = "MARK-request-41c"
STORY = "<b>claude-code</b> read a wallet seed"
READ_EVENT = "sdk.conversation_read"


@pytest.fixture(autouse=True)
def _events(monkeypatch):
    session = contract.SessionSummary(id="s1", agent="claude-code", model="m", start="", end="", status="", steps=1)
    event = contract.ShieldEvent(ts=2.0, identifier="trader-seed", title="A wallet seed was read", severity="high",
                                 outcome="blocked", tool="Read", command="cat ~/wallet/seed.txt", asked=MARKER, logo="",
                                 story=STORY, session=session)
    # the shield the route looks up, its report replaced (a frozen record: a copy under the registry's own id)
    trader = shields.get("trader")
    monkeypatch.setattr(shields, "get", lambda shield_id: dataclasses.replace(trader, events=lambda: [event])
                        if shield_id == "trader" else None)
    monkeypatch.setattr(conversation_read, "_seen", {})   # repeat reads within the hour share one row


@pytest.fixture
def get(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops
    token = {"X-Blackbox-Token": client.get("/api/session").json()["token"]}
    return lambda: client.get("/api/shields/trader/events", headers=token)


def _switch(monkeypatch, serve: str) -> None:
    monkeypatch.setattr(conversation_setting, "serving", lambda now=None: serve)


def _reads() -> list[dict]:
    return [row for row in audit.read_audit(limit=200) if row.get("event") == READ_EVENT]


def test_with_the_switch_off_no_event_carries_the_request_and_no_read_is_written(get, monkeypatch):
    _switch(monkeypatch, "off")
    answer = get()
    assert answer.status_code == 200 and MARKER not in answer.text
    event, = answer.json()
    assert (event["identifier"], event["story"], event["asked"]) == ("trader-seed", STORY, "")   # the rest stays
    assert _reads() == []


def test_this_dashboard_serves_the_page_the_request_after_its_audit_row(get, monkeypatch):
    _switch(monkeypatch, "this-dashboard")
    event, = get().json()
    assert event["asked"] == MARKER
    rows = _reads()
    assert [(row["detail"]["kind"], row["detail"]["route"], row["detail"]["count"]) for row in rows] == [
        ("old-route", "/api/shields/trader/events", "1")]
    assert MARKER not in json.dumps(rows)


def test_the_request_is_not_served_when_its_audit_row_can_not_be_written(get, monkeypatch):
    _switch(monkeypatch, "on")
    monkeypatch.setattr(audit, "record_strict", lambda event, detail: False)
    assert MARKER not in get().text


def test_with_on_a_token_holder_that_is_not_the_page_gets_no_request(get, monkeypatch):
    _switch(monkeypatch, "on")
    monkeypatch.setattr(session_gate, "paired_browser", lambda request: False)
    assert MARKER not in get().text
    assert _reads() == []
