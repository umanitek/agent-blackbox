"""One refusal is recorded once, even when the spool replay runs before the engine stored the hook's key (BB-421, DEC-459;
plugins/blackbox/agent_hooks/protect/spool/waiting.py).

On a busy machine a hook gives up, refuses the call and leaves its signed note while its question, which brings the key that proves
the note, still waits for the engine. Contract:

- the note waits for that key; proven, it is the one row of its call;
- one the key does not prove is recorded marked not verified, and the engine's own answer beside it;
- one whose key never comes, or that can not wait, is recorded marked not verified: no note is ever lost, also not when the
  dashboard stops while it waits;
- a call its hook decided in time and that is recorded later says so.
"""

from __future__ import annotations

import json
import os
import time

import pytest

from plugins.blackbox import agent_hooks, audit, guard
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import events, judge_here, late_calls, recorder, spool
from plugins.blackbox.agent_hooks.protect.spool import waiting
from plugins.blackbox.kernel.agent_hosts import NOT_VERIFIED, RECORDED_LATE

KEY, OTHER_KEY = "5f" * 16, "00" * 16
VERDICTS = {"allow": {"findings": [], "blocked": [], "decision": "", "message": ""}}


@pytest.fixture(autouse=True)
def engine(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    store.reset()
    events._answered.clear()
    late_calls.reset()
    waiting.reset()
    monkeypatch.setattr(observe.platform, "process_table", lambda: "")
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: [])
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    tracking._seen.update(at=0.0, table={}, running=[], pids=frozenset(), new_profiles=False)
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: {k: (list(v) if isinstance(v, list) else v) for k, v in VERDICTS["allow"].items()})
    monkeypatch.setattr(events, "_from_sender", lambda event, sender: (event, ""))
    monkeypatch.setattr(spool, "_journal", list)   # never this machine's own
    yield
    recorder.settle(5.0)
    store.reset()
    late_calls.reset()
    waiting.reset()


def _body(call="c1", key=KEY):
    return {"agent": "claude-code", "event": "pre_tool", "session": "s1", "cwd": "/w/shop", "sandboxed": True, "tool_name": "Bash",
            "args": {"command": "echo hello"}, "tool_call_id": call, "text": "", "pid": os.getpid(), "note_key": key}


def _note(call="c1", key=KEY, decided="block", late=True):
    assert judge_here._spooled(str(spool.folder()), _body(call, key), decided, late, "")


def _engine_answers_late(call="c1", key=KEY):
    events.answer_event({**_body(call, key), "answer_by": round(time.time() - 1, 3)}, sender=object())


def _later(monkeypatch, *, waited_out=False):
    """The next look, once no hook can still leave a note; *waited_out*: and no note waits any longer."""
    now, ticks = time.time(), time.monotonic()
    with monkeypatch.context() as later:
        later.setattr(late_calls.time, "time", lambda: now + late_calls.SETTLE_SECONDS + 5)
        if waited_out:
            later.setattr(waiting.time, "monotonic", lambda: ticks + waiting.WAIT_SECONDS + 1)
        spool.replay()
        assert recorder.settle(5.0)


def _rows(call="c1"):
    assert recorder.settle(5.0)
    rows = [r["detail"] for r in audit.read_audit(limit=200) if r["event"] == "pre_tool_call"]
    return [row for row in rows if row.get("tool_call_id") == call]


def _audit(call="c1"):
    return [row["decision"] for row in _rows(call)]


def test_signed_note_replayed_before_the_engine_stored_its_key(monkeypatch):
    # The hook's own SIGNED note is spooled and replayed BEFORE the engine's answer_event stored the key (asked).
    _note()
    spool.replay()                                                     # the key is not stored yet
    # Now the engine's late answer arrives (stores the key, holds the answer).
    _engine_answers_late()
    _later(monkeypatch)
    assert _audit() == ["block"], f"one refusal recorded as {_audit()}"
    assert NOT_VERIFIED not in _rows()[0], "its key came: it is proven"
    _later(monkeypatch, waited_out=True)
    assert _audit() == ["block"]


def test_a_question_that_comes_during_the_look_adds_no_row(monkeypatch):
    """After the look read the waiting notes and before it records the engine's late answers."""
    _note()
    spool.replay()
    real = spool._record_waited

    def then_asked():
        recorded = real()
        _engine_answers_late()
        return recorded
    with monkeypatch.context() as racing:
        racing.setattr(spool, "_record_waited", then_asked)
        _later(monkeypatch)
    _later(monkeypatch)
    assert _audit() == ["block"]


@pytest.mark.parametrize("change", [{"decided": "allow", "late": False}, {"mode": "audit"}, {"signature": "0" * 64}])
def test_a_note_its_key_does_not_prove_is_recorded_beside_the_engines_answer(monkeypatch, change):
    _note()
    [note] = spool.folder().glob("*.json")
    note.write_text(json.dumps({**json.loads(note.read_text(encoding="utf-8")), **change}), encoding="utf-8")
    spool.replay()
    _engine_answers_late()
    _later(monkeypatch)
    assert sorted(_audit()) == sorted(["allow" if "decided" in change else "block", "allow"])
    assert [NOT_VERIFIED in row for row in _rows()].count(True) == 1, "the note's row is marked, the engine's is not"


@pytest.mark.parametrize("forged_first", [True, False])
def test_a_forged_note_never_hides_the_hooks_own(monkeypatch, forged_first):
    for key in (OTHER_KEY, KEY) if forged_first else (KEY, OTHER_KEY):
        _note(key=key, decided="block" if key == KEY else "allow", late=key == KEY)
    spool.replay()
    _engine_answers_late()
    _later(monkeypatch)
    assert sorted((row["decision"], NOT_VERIFIED in row) for row in _rows()) == [("allow", True), ("block", False)]


def test_a_note_whose_key_never_comes_is_recorded_once_and_marked(monkeypatch):
    _note()
    spool.replay()
    assert _audit() == [], "it waits"
    _later(monkeypatch, waited_out=True)
    _later(monkeypatch, waited_out=True)
    assert [(row["decision"], row[NOT_VERIFIED]) for row in _rows()] == [("block", True)]


def test_a_row_that_is_not_verified_never_costs_the_engines_own(monkeypatch):
    _note()
    _later(monkeypatch)
    _later(monkeypatch, waited_out=True)
    _engine_answers_late()
    _later(monkeypatch)
    assert sorted(_audit()) == ["allow", "block"]


@pytest.mark.parametrize("why", ["full", "not kept"])
def test_a_note_that_can_not_wait_is_recorded_at_once(monkeypatch, why):
    if why == "full":
        monkeypatch.setattr(waiting, "MAX_WAITING", 0)
    else:
        monkeypatch.setattr(waiting, "write_json_object", lambda *_a, **_k: False)
    _note()
    spool.replay()
    assert [(row["decision"], row[NOT_VERIFIED]) for row in _rows()] == [("block", True)]


def test_a_waiting_note_outlives_the_dashboard_and_is_not_kept_where_an_agent_writes(monkeypatch):
    _note()
    spool.replay()
    assert not list(spool.folder().glob("*.json"))
    waiting.reset()   # the dashboard stopped; the next one looks
    spool.replay()
    assert [(row["decision"], row[NOT_VERIFIED]) for row in _rows()] == [("block", True)]
    spool.replay()
    assert len(_rows()) == 1 and not list(waiting._folder().iterdir()), "its copy is gone"


def test_a_copy_removed_while_the_note_waits_loses_nothing(monkeypatch):
    _note()
    spool.replay()
    for copy in waiting._folder().iterdir():
        copy.unlink()
    _later(monkeypatch, waited_out=True)
    assert _audit() == ["block"]


@pytest.mark.parametrize("late", [False, True])
def test_a_call_decided_in_time_and_recorded_later_says_so(monkeypatch, late):
    """The hook judged the call itself and answered its agent; inside the sandbox it could only leave a note. *late*: it was not
    judged in time, so nothing was decided."""
    _note(decided="block" if late else "allow", late=late)
    spool.replay()
    _engine_answers_late()
    _later(monkeypatch)
    [row] = _rows()
    assert row.get(RECORDED_LATE, False) is not late
