"""The engine sends the ask and approval events a companion app needs, and the contract names only what it sends.

The v1 contract named ten event kinds, but the engine only ever sent ``finding`` (and ``gap``): a program waiting for
an ask or a held change waited forever, and the Python test engine sent kinds no Blackbox sends. Decided: the engine
sends the events the companion app needs from the places that create them, and the contract drops every kind the
engine does not send.

Contracts:
* an agent's ask, opened where every ask is opened (File Shield's request store), is an ``ask.waiting`` event, and its
  answer an ``ask.answered`` one: both about that agent and its instance (an agent reads only its own), and neither
  carries the owner-only sentence, the project or the agent's words;
* a change held for the person is one ``approval.waiting`` event (held again unchanged: none more), and its answer
  (approved, denied, or confirmed by the person) an ``approval.done`` one: no agent's, so only the person's own
  programs read them;
* every way an ask or a held change closes ends it with its closing event, and the event says how (``outcome``): an
  ask answered or ``expired`` (nobody answered in time), a change ``approved``, ``denied``, ``expired`` unanswered, or
  ``dropped`` when more than ``MAX_HELD`` were waiting: a program waiting on events always hears it closed;
* the event log refuses a kind it does not name, and the contract's ``Event.kind`` is exactly the log's kinds;
* the Python test engine refuses to send a kind the engine never sends.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from plugins.blackbox.approvals.store import answer_message, sign
from tests.plugins._approvals import UNPINNED, pair_confirmed, unpinned_store

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
KEY = bytes([9] * 32)
SETTINGS, AUDIT = "/api/settings", b'{"mode":"audit"}'


@pytest.fixture()
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    from plugins.blackbox.kernel import event_log
    return event_log


def _events(log, **scope) -> list[dict]:
    return [row for row in log.after("", **scope).items if row["kind"] != "gap"]


def test_an_agents_ask_and_its_answer_are_events_about_that_agent_only(log):
    from plugins.blackbox.shields.files.sandbox.permissions import requests
    requests.reset()
    opened = requests.raise_request("network-outbound", "codex", "codex:1", "/Users/me/secret-project",
                                    "fetch https://example.invalid/private")
    assert opened is not None
    requests.take(opened.id)
    events = _events(log)
    assert [(row["kind"], row["ref"], row["agent"]) for row in events] == [
        ("ask.waiting", opened.id, "codex"), ("ask.answered", opened.id, "codex")]
    assert len(_events(log, agent="codex", instance="codex:1")) == 2 and _events(log, agent="codex", instance="codex:2") == []
    for row in events:
        assert "secret-project" not in row["summary"] and "example.invalid" not in row["summary"]
    assert _events(log, agent="claude-code") == []


def test_a_held_change_and_its_answer_are_events_only_the_persons_programs_read(log):
    store = unpinned_store()
    assert pair_confirmed(store, KEY)
    held = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])   # the same change again: no second event
    assert store.answer(held.id, True, sign(KEY, answer_message("approve", held)), caller=UNPINNED)
    mine = [(row["kind"], row["ref"]) for row in _events(log) if row["ref"] == held.id]
    assert mine == [("approval.waiting", held.id), ("approval.done", held.id)]
    assert all(row["agent"] == "" for row in _events(log) if row["ref"] == held.id)
    assert not [row for row in _events(log, agent="codex") if row["ref"] == held.id]


def test_a_denied_and_a_confirmed_change_each_end_with_approval_done(log):
    store = unpinned_store()
    assert pair_confirmed(store, KEY)
    denied = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    assert store.answer(denied.id, False, sign(KEY, answer_message("deny", denied)), caller=UNPINNED)
    confirmed = store.hold("/api/protection/stop", b"{}", ["Stop Blackbox"])
    assert store.approve_confirmed(confirmed.id)
    done = {row["ref"] for row in _events(log) if row["kind"] == "approval.done"}
    assert {denied.id, confirmed.id} <= done


class _Clock:
    """A clock the test moves."""

    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def _outcome(log, ref: str, kind: str) -> list[str]:
    return [row["outcome"] for row in _events(log) if row["ref"] == ref and row["kind"] == kind]


def test_an_ask_answered_or_expired_says_so_in_its_closing_event(log):
    from plugins.blackbox.shields.files.sandbox.permissions import requests
    requests.reset()
    answered = requests.raise_request("network-outbound", "codex", "codex:1", "/p", "fetch a", now=1000.0)
    requests.take(answered.id)
    expiring = requests.raise_request("network-outbound", "codex", "codex:1", "/p", "fetch b", now=1000.0, target="b")
    assert requests.pending(now=1000.0 + requests.ANSWER_SECONDS + 1) == []
    assert _outcome(log, answered.id, "ask.answered") == ["answered"]
    assert _outcome(log, expiring.id, "ask.answered") == ["expired"]
    assert [row["agent"] for row in _events(log, agent="codex", instance="codex:1") if row["ref"] == expiring.id] == [
        "codex", "codex"]   # the agent that asked hears it closed
    assert _outcome(log, expiring.id, "ask.waiting") == [""]


def test_a_held_change_approved_denied_expired_or_dropped_says_so_in_approval_done(log):
    from plugins.blackbox.approvals.store import APPROVAL_TTL_SECONDS, MAX_HELD
    clock = _Clock()
    store = unpinned_store(clock=clock)
    assert pair_confirmed(store, KEY)
    approved = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    assert store.answer(approved.id, True, sign(KEY, answer_message("approve", approved)), caller=UNPINNED)
    denied = store.hold(SETTINGS, b'{"mode":"off"}', ["Turn protection off"])
    assert store.answer(denied.id, False, sign(KEY, answer_message("deny", denied)), caller=UNPINNED)
    expired = store.hold(SETTINGS, b'{"mode":"x"}', ["Switch mode"])
    clock.now += APPROVAL_TTL_SECONDS + 1
    assert store.get(expired.id) is None
    first = store.hold("/api/protection/stop", b'{"n":0}', ["Stop Blackbox"])
    for n in range(1, MAX_HELD + 1):
        store.hold("/api/protection/stop", b'{"n":%d}' % n, ["Stop Blackbox"])
    assert store.get(first.id) is None
    assert _outcome(log, approved.id, "approval.done") == ["approved"]
    assert _outcome(log, denied.id, "approval.done") == ["denied"]
    assert _outcome(log, expired.id, "approval.done") == ["expired"]
    assert _outcome(log, first.id, "approval.done") == ["dropped"]
    assert all(row["agent"] == "" for row in _events(log) if row["kind"].startswith("approval."))


def test_the_contract_names_each_outcome_the_engine_sends(log):
    from plugins.blackbox.engine import models
    from plugins.blackbox.engine.models.fields import choices
    assert set(choices(models.Event, "outcome")) == {"", *(name for names in log.OUTCOMES.values() for name in names)}
    assert log.emit("ask.answered", "x", outcome="maybe") is None   # an outcome the kind does not have: not written


def test_the_log_refuses_a_kind_it_does_not_name_and_the_contract_names_exactly_its_kinds(log):
    from plugins.blackbox.engine import models
    from plugins.blackbox.engine.models.fields import choices
    assert log.emit("verdict.blocked", "x") is None and _events(log) == []
    assert set(choices(models.Event, "kind")) == set(log.KINDS) | {"gap"}


def test_the_python_test_engine_refuses_a_kind_the_engine_never_sends():
    if str(SDK) not in sys.path:
        sys.path.insert(0, str(SDK))
    from blackbox.testing import FakeEngine
    with FakeEngine() as engine:
        with pytest.raises(ValueError):
            engine.emit("shield.changed", "s-1")
        assert engine.emit("approval.waiting", "a-1").kind == "approval.waiting"
