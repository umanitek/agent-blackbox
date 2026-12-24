"""One shield event read WHOLE through v1 (DEC-290 kind C): the person's request (``asked``) and the story that
quotes it, which a list never serves. On the real app, in the order of every conversation-text read:

* an agent is refused; the owner key from a process whose ancestry could not be read is no credential (``not_authorized``);
* the person's switch decides: ``off`` is ``conversation_text_off``;
* the event is named by its ``event_id`` (``shields.event_id``, as the list gives it), never a place; an unknown id
  is 404, and nothing is audited;
* the audit row is written before the text is served (kind ``shield-event``: the shield and the event id, never the
  request), and an unwritable row is 503.
"""

from __future__ import annotations

import json

import pytest

from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1
from test_blackbox_dashboard_v1_shield_events import MARKER, _events

pytestmark = pytest.mark.browser_pairing   # an owner program, told apart from the page by the real check


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    # WHY a fresh repeat table: every test reads the same event, and a repeat within the hour is counted, not
    # written again (the read's design), so a read in one test would hide the next test's audit row.
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "_seen", {})
    return build_v1(tmp_path, monkeypatch)


def _owner(v1, *, verified=True):
    v1.caller["asker"] = v1.asker(pid=4243, program="/usr/bin/python3", signer="", agent="", read=verified)
    return {"X-Blackbox-Token": v1.bearer}


def _read(v1, event, **owner):
    return v1.client.get(f"/api/v1/shields/trader/event?event={event}", headers=_owner(v1, **owner))


def _on(monkeypatch):
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: "on")


def _read_rows():
    path = load_blackbox("kernel.constants").blackbox_home() / "audit.jsonl"
    rows = map(json.loads, path.read_text(encoding="utf-8").splitlines()) if path.exists() else ()
    return [row for row in rows if row.get("event") == "sdk.conversation_read"]


def _listed_id(v1):
    listed = v1.client.get("/api/v1/shields/trader/events", headers=_owner(v1)).json()["items"]
    return listed[0]["event_id"]   # the Trader event holding the request, newest first


def test_one_event_is_served_whole_by_its_listed_id_after_its_audit_row(v1, monkeypatch):
    _events(monkeypatch)
    _on(monkeypatch)
    event = _listed_id(v1)
    answer = _read(v1, event)
    assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"
    body = answer.json()
    assert body["asked"] == MARKER and MARKER not in body["story"] and body["event_id"] == event   # asked alone (R5)
    (row,) = _read_rows()
    assert (row["detail"]["kind"], row["detail"]["shield"], row["detail"]["event"]) == ("shield-event", "trader", event)
    assert MARKER not in json.dumps(row)


def test_the_switch_the_caller_and_an_unknown_event_refuse_and_nothing_is_audited(v1, monkeypatch):
    _events(monkeypatch)
    event = _listed_id(v1)
    off = _read(v1, event)
    assert off.status_code == 403 and off.json()["error"]["code"] == "conversation_text_off" and MARKER not in off.text
    _on(monkeypatch)
    assert _read(v1, event, verified=False).json()["error"]["code"] == "not_authorized"
    assert _read(v1, "0" * 16).status_code == 404
    as_agent(v1)
    assert v1.client.get(f"/api/v1/shields/trader/event?event={event}").status_code == 403
    assert _read_rows() == []


def test_an_unwritable_audit_row_serves_nothing(v1, monkeypatch):
    _events(monkeypatch)
    _on(monkeypatch)
    event = _listed_id(v1)
    monkeypatch.setattr(load_blackbox("audit"), "record_strict", lambda *_args, **_kw: False)
    answer = _read(v1, event)
    assert answer.status_code == 503 and MARKER not in answer.text
