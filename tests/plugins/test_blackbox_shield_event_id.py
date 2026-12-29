"""Every shield event has one stable id, derived from the event and never its place (DEC-290's one-event read).

The one-event read (the request and the full story of ONE event, gated and audited like the conversation read) needs
to name an event. A place in the list shifts as events arrive and logs are trimmed, so a read by place could answer
another event. Contracts (``shields.event_id``, served as ``ShieldEvent.event_id`` in v1):
- the same event read twice has the same id; an event arriving in front changes no other event's id;
- two events of one shield in the same second, on different paths, have different ids;
- the id never depends on the person's request or the story's prose (a rewritten story keeps the id);
- the v1 list carries each event's id, and it is the one ``shields.event_id`` gives.
Red on cd935e4063 (no event id).
"""

from __future__ import annotations

import dataclasses
import re

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1
from test_blackbox_dashboard_v1_shield_events import _events


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _event(ts=5.0, path="~/.ssh/id_ed25519", **fields):
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id="", agent="", model="", start="", end="", status="", steps=0)
    base = contract.ShieldEvent(ts=ts, identifier="files:change-protected", title=f"A program modified {path}",
                                severity="high", outcome="seen", tool="", command="", asked="", logo="", story="",
                                session=session, facts=(contract.EventFact("Path", path, mono=True),
                                                        contract.EventFact("Change", "modified")))
    return dataclasses.replace(base, **fields)


def test_an_event_has_one_short_id_that_two_reads_agree_on():
    shields = load_blackbox("shields")
    first, again = shields.event_id("files", _event()), shields.event_id("files", _event())
    assert first == again and re.fullmatch(r"[0-9a-f]{16}", first)
    assert shields.event_id("network", _event()) != first, "another shield's event is another event"


def test_two_changes_in_one_second_on_different_paths_are_two_events():
    shields = load_blackbox("shields")
    assert shields.event_id("files", _event(path="~/a")) != shields.event_id("files", _event(path="~/b"))
    assert shields.event_id("files", _event(ts=5.0)) != shields.event_id("files", _event(ts=5.5))


def test_the_id_never_depends_on_the_request_or_the_prose():
    shields = load_blackbox("shields")
    plain = shields.event_id("trader", _event())
    assert shields.event_id("trader", _event(asked="the person's own words", story="<b>rewritten</b>",
                                             title="Reworded title")) == plain


def test_the_v1_list_carries_each_events_id_never_its_place(v1, monkeypatch):
    asked, plain = _events(monkeypatch)
    shields = load_blackbox("shields")
    as_plain_program(v1)
    items = v1.client.get("/api/v1/shields/trader/events", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert [item["event_id"] for item in items] == [shields.event_id("trader", asked), shields.event_id("trader", plain)]
    newer = _event(ts=9.0)
    monkeypatch.setattr(shields, "events", lambda shield_id: [newer, asked, plain] if shield_id == "trader" else [])
    again = v1.client.get("/api/v1/shields/trader/events", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert [item["event_id"] for item in again[1:]] == [item["event_id"] for item in items], "a new event moved the ids"


def test_a_trader_event_keeps_its_id_while_its_session_grows():
    """Review of 774262df10: Trader's facts carry the Session line (its status and step count) and warning signs in
    Blackbox's words, so the same threat and step got another id once the session moved, and the one-event read
    answered 404 on an id the list had just given. Only the data facts (shown fixed-width: the command, the rule,
    a path) and the session's id are in the id now, never the prose around them."""
    contract, trader = load_blackbox("shields.contract"), load_blackbox("shields.trader.events")
    shields = load_blackbox("shields")

    def seen(status: str, steps: int, warned: list[str]):
        session = contract.SessionSummary(id="s-42", agent="claude-code", model="m", start="", end="", status=status, steps=steps)
        bare = contract.ShieldEvent(ts=7.0, identifier="trader-seed", title="A wallet seed was read", severity="high",
                                    outcome="blocked", tool="Bash", command="cat ~/wallet/seed.txt", asked="", logo="",
                                    story="", session=session)
        return dataclasses.replace(bare, facts=trader._facts(bare, "", "", {}, warned))

    early, later = seen("running", 3, []), seen("ended", 9, ["it listed the wallet folder first"])
    assert early.facts != later.facts, "control: the session line and the warning signs did change"
    assert shields.event_id("trader", early) == shields.event_id("trader", later)
    other_session = dataclasses.replace(early, session=dataclasses.replace(early.session, id="s-43"))
    assert shields.event_id("trader", other_session) != shields.event_id("trader", early)


def test_two_events_of_one_second_on_one_path_are_two_events():
    """Review of fa769ecfa9: hashing only the fixed-width facts left out what tells such events apart — a file created
    and deleted in one second, two programs the sandbox refused on one path — and they shared one id, so the
    one-event read answered one of them for the other. The facts that name WHICH thing happened (the kind of change,
    the program, the account, the agent) are identity facts and are in the id; Blackbox's prose still is not."""
    shields, events, changes = load_blackbox("shields"), load_blackbox("shields.files.events"), load_blackbox("shields.files.changes")

    def change(kind: str, program: str = "") -> object:
        return changes.FileChange(seq=1, ts=12.0, path="/Users/me/.ssh/id_rsa", kind=kind, item="~/.ssh",
                                  scope=changes.PROTECTED, program=program)

    created, removed = events._change_event(change("created")), events._change_event(change("removed"))
    assert shields.event_id("files", created) != shields.event_id("files", removed)
    first, second = events._denial_event(change(changes.DENIED, "python3")), events._denial_event(change(changes.DENIED, "curl"))
    assert shields.event_id("files", first) != shields.event_id("files", second)


def test_two_reaches_into_one_protected_folder_in_one_second_are_two_events_and_identity_is_not_shown():
    """Review of 5a5f9a881f: a File Shield hit named only the protected item and the agent, so two files of one
    protected folder reached in one second shared an id; and the identity flag reached every event's JSON, though
    only the id reads it."""
    shields, events = load_blackbox("shields"), load_blackbox("shields.files.events")

    def hit(path: str) -> object:
        return events._hit_event({"ts": 9.0, "identifier": events.FOLDER_HIT_ID, "framework": "claude-code", "decision": "block",
                                  "tool_name": "Read", "fields": {"item": "~/.ssh", "path": path, "route": "read"}})

    first, second = hit("~/.ssh/id_rsa"), hit("~/.ssh/id_ed25519")
    assert shields.event_id("files", first) != shields.event_id("files", second)
    assert all("identity" not in fact for fact in first.as_json()["facts"])
