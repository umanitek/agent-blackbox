"""The audit says what became of a call, not what the engine answered to nobody (Linux live round, 1.10.0, row CON-01).

Under load the engine answered "allow" after the hook had stopped waiting and refused the call. The engine recorded its
answer, and the hook's own record was dropped as a repeat of it: 8 of 10 refused calls read "allow".
"""

from __future__ import annotations

import json
import os
import time

import pytest

from plugins.blackbox import agent_hooks, audit, guard
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import events, judge_here, late_calls, recorder, runner, spool
from plugins.blackbox.agent_hooks.protect.spool import waiting
from plugins.blackbox.agent_hooks.protect.answers import SIGNATURE, note_signature
from plugins.blackbox.kernel.agent_hosts import DECISION_TOO_LATE, NOT_VERIFIED, NOT_VERIFIED_SAID
from plugins.blackbox.notify import wording

#: The one-time key a hook sends with its question, and signs its note with.
KEY = "5f" * 16
VERDICTS = {"allow": {"findings": [], "blocked": [], "decision": "", "message": ""},
            "block": {"findings": [{"identifier": "escalation:terminal:x", "category": "escalation", "severity": "critical",
                                    "title": "t", "evidence": "e", "source": "public"}],
                      "blocked": ["escalation:terminal:x"], "decision": "block", "message": "Blocked."}}


@pytest.fixture(autouse=True)
def engine(monkeypatch, tmp_path):
    """``engine(answer)``: what the engine's check says from now on."""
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

    def says(answer: str) -> None:
        monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: {key: list(value) if isinstance(value, list) else value
                                                                      for key, value in VERDICTS[answer].items()})
    says("allow")
    # Never this machine's own journal: a slow or used one adds a finding of its own (BB-421: seen once on GitHub's Linux).
    monkeypatch.setattr(spool, "_journal", list)
    # The connection these events come in on is the agent's own hook runner's (proven in test_blackbox_agent_hook_sender_check).
    monkeypatch.setattr(events, "_from_sender", lambda event, sender: (event, ""))
    yield says
    recorder.settle(5.0)
    store.reset()
    late_calls.reset()


def _body(call: str = "c1") -> dict:
    return {"agent": "claude-code", "event": "pre_tool", "session": "s1", "cwd": "/w/shop", "sandboxed": True, "tool_name": "Bash",
            "args": {"command": "echo hello"}, "tool_call_id": call, "text": "", "pid": os.getpid(), "note_key": KEY}


def _engine_answers(call: str = "c1", late_by: float = 1.0) -> None:
    events.answer_event({**_body(call), "answer_by": round(time.time() - late_by, 3)}, sender=object())
    assert recorder.settle(5.0)


def _hook_records(call: str = "c1", decided: str = "block", late: bool = True, mode: str = "") -> None:
    assert judge_here._spooled(str(spool.folder()), _body(call), decided, late, mode)


def _agent_forges(call: str = "c1", decided: str = "block", late: bool = True, **body) -> None:
    """A note any program of the person's can write into the spool; it does not know the hook's key."""
    assert judge_here._spooled(str(spool.folder()), {**_body(call), "note_key": "00" * 16, **body}, decided, late, "")


def _audit(call: str = "c1") -> list[str]:
    assert recorder.settle(5.0)
    rows = [row for row in audit.read_audit(limit=200) if (row.get("detail") or {}).get("tool_call_id") == call]
    return [row["detail"]["decision"] for row in rows if row["event"] == "pre_tool_call"]


def _time_passes(monkeypatch) -> None:
    now = time.time()
    monkeypatch.setattr(late_calls.time, "time", lambda: now + late_calls.SETTLE_SECONDS + 5)


@pytest.mark.parametrize("answer", ["allow", "block"])
def test_a_call_the_hook_refused_is_recorded_as_refused_once(engine, monkeypatch, answer):
    engine(answer)
    _engine_answers()
    _hook_records()
    spool.replay()
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]
    [session] = [item for item in store.all_instances() if item.kind == "session"]
    assert (session.refused, session.too_late) == (1, 0)


def test_the_hooks_record_wins_when_it_comes_before_the_engine_is_done(engine, monkeypatch):
    late = {**_body(), "answer_by": round(time.time() - 1, 3)}
    _answer, judged = events.judge(late, sender=object())          # judged, not yet recorded
    events._answered.clear()                                      # as while it was still judging
    _hook_records()
    spool.replay()
    assert late_calls.hold(judged)
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]


def test_an_answer_given_in_time_that_never_arrived_is_followed_by_the_refusal(engine):
    _engine_answers(late_by=-3.0)                                 # recorded at once: nothing says it will not arrive
    assert _audit() == ["allow"]
    _hook_records()
    _hook_records()                                               # an agent can report one call through two hook forms
    spool.replay()
    assert sorted(_audit()) == ["allow", "block"]


def test_the_hooks_own_allow_after_a_late_stop_is_too_late(engine):
    engine("block")
    _engine_answers()
    _hook_records(decided="allow", late=False)
    spool.replay()
    assert _audit() == [DECISION_TOO_LATE]


@pytest.mark.parametrize("answer, recorded", [("allow", "allow"), ("block", DECISION_TOO_LATE)])
def test_an_engines_late_answer_is_recorded_when_no_hook_record_comes(engine, monkeypatch, answer, recorded):
    engine(answer)
    _engine_answers()
    spool.replay()
    assert _audit() == []                                         # held: what became of it is not known yet
    _time_passes(monkeypatch)
    spool.replay()
    spool.replay()
    assert _audit() == [recorded]


def test_a_hook_that_wrote_its_record_itself_is_not_followed_by_the_engines(engine, monkeypatch):
    """Outside the sandbox the hook writes the audit row from its own process."""
    _engine_answers()
    audit.record_for("claude-code", event="pre_tool_call", workspace="/w/shop",
                     detail={"tool_call_id": "c1", "tool_name": "Bash", "decision": "block"})
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]


def test_an_answer_well_in_time_is_recorded_at_once(engine):
    engine("block")
    _engine_answers(late_by=-3.0)
    assert _audit() == ["block"]


def test_no_more_than_the_most_calls_are_held(engine, monkeypatch):
    monkeypatch.setattr(late_calls, "MAX_CALLS", 2)
    for call in ("c1", "c2", "c3"):
        _engine_answers(call)
    spool.replay()
    assert (_audit("c1"), _audit("c2"), _audit("c3")) == (["allow"], [], [])   # the oldest is written, never dropped


# -- the held calls are never lost to one failure (review) -------------------------------------------------------------

def test_one_write_that_fails_loses_no_other_held_call(engine, monkeypatch):
    for call in ("c1", "c2", "c3"):
        _engine_answers(call)
    real, failed = events.bookkeep, []

    def first_fails(judged):
        if not failed:
            failed.append(judged)
            raise OSError("disk full")
        real(judged)
    monkeypatch.setattr(events, "bookkeep", first_fails)
    _time_passes(monkeypatch)
    spool.replay()
    assert recorder.settle(5.0)
    assert (_audit("c1"), _audit("c2"), _audit("c3")) == ([], ["allow"], ["allow"])


def test_held_calls_wait_for_the_next_look_when_the_audit_can_not_be_read(engine, monkeypatch):
    for call in ("c1", "c2"):
        _engine_answers(call)
    _time_passes(monkeypatch)
    with monkeypatch.context() as patch:
        patch.setattr(audit, "read_audit", lambda **_: (_ for _ in ()).throw(OSError("busy")))
        spool.replay()
    spool.replay()
    assert recorder.settle(5.0)
    assert (_audit("c1"), _audit("c2")) == (["allow"], ["allow"])


def test_a_spool_that_can_not_be_read_does_not_keep_a_held_call_waiting(engine, monkeypatch):
    _engine_answers()
    _time_passes(monkeypatch)
    monkeypatch.setattr(spool, "_replay", lambda: (_ for _ in ()).throw(OSError("no spool")))
    assert spool.replay() == 0
    assert recorder.settle(5.0) and _audit() == ["allow"]


# -- a note only the hook can have written (review) --------------------------------------------------------------------

def test_a_forged_refusal_of_a_call_that_ran_adds_no_row(engine):
    _engine_answers(late_by=-3.0)
    _agent_forges()
    spool.replay()
    assert _audit() == ["allow"]


def test_a_forged_refusal_does_not_replace_a_held_answer(engine, monkeypatch):
    _engine_answers()
    _agent_forges()
    spool.replay()
    _time_passes(monkeypatch)
    spool.replay()
    assert recorder.settle(5.0) and _audit() == ["allow"]


def test_the_hooks_own_note_still_counts_after_a_forged_one(engine):
    _engine_answers()
    _agent_forges(decided="allow", late=False)
    _hook_records()
    spool.replay()
    assert _audit() == ["block"]


@pytest.mark.parametrize("changed", [{"decided": "block"}, {"decided": "block", "mode": "block"}, {"mode": "audit"}, {"mode": ""}])
def test_a_note_changed_after_the_hook_wrote_it_is_not_taken(engine, changed):
    """The mode it was judged in is signed with the rest."""
    _engine_answers(late_by=-3.0)
    _hook_records(decided="allow", late=False, mode="block")
    [note] = spool.folder().glob("*.json")
    note.write_text(json.dumps({**json.loads(note.read_text(encoding="utf-8")), **changed}), encoding="utf-8")
    assert spool.replay() == 0
    assert _audit() == ["allow"]


def _no_question_comes(monkeypatch) -> None:
    """No signed note waits for its call's key (that wait: test_blackbox_refusal_recorded_once)."""
    monkeypatch.setattr(waiting, "WAIT_SECONDS", 0.0)


def test_a_note_left_before_the_call_never_answers_for_it(engine):
    """A harmless command under the real call's id, spooled first: the real call was given that one's "allow"."""
    _agent_forges(decided="allow", late=False)
    spool.replay()
    engine("block")
    answer = events.answer_event({**_body(), "answer_by": time.time() + 3}, sender=object())
    assert answer["decision"] == "block"
    assert recorder.settle(5.0) and "block" in _audit()


def test_a_note_left_before_the_call_never_hides_its_late_answer(engine, monkeypatch):
    _agent_forges()
    spool.replay()
    _engine_answers()
    _time_passes(monkeypatch)
    spool.replay()
    assert sorted(_audit()) == ["allow", "block"]


def test_the_hook_signs_its_note_with_the_key_it_sent_and_never_writes_the_key(engine, monkeypatch):
    sent = []

    def no_answer(url, body, deadline=0.0):
        sent.append(dict(body))
        raise TimeoutError
    monkeypatch.setattr(judge_here, "ask", no_answer)
    monkeypatch.setattr(judge_here, "_judge_in_time", lambda *_: judge_here.Verdict({"decision": "block"}, late=True, unrecorded=True))
    body = {key: value for key, value in _body().items() if key != "note_key"}
    judge_here.keep(runner.answer_in_time("http://127.0.0.1:1", "pre_tool", body), body)
    [asked] = sent
    [note] = spool.folder().glob("*.json")
    assert len(asked["note_key"]) == 32 and asked["note_key"] not in note.read_text(encoding="utf-8")
    events.answer_event({**asked, "answer_by": time.time() - 1}, sender=object())
    spool.replay()
    assert _audit() == ["block"]


# -- what a note no hook signed can still say (security review) ---------------------------------------------------------

def _rows() -> list[dict]:
    assert recorder.settle(5.0)
    return [row["detail"] for row in reversed(audit.read_audit(limit=200)) if row["event"] in ("pre_tool_call", "post_tool_call")]


def _asks(key: str, late_by: float = -3.0) -> None:
    events.answer_event({**_body(), "note_key": key, "answer_by": round(time.time() - late_by, 3)}, sender=object())


@pytest.mark.parametrize("spelled", ["c1\x00", "c1\u200b", "\x7fc1"])
def test_a_call_id_the_audit_writes_the_same_is_the_same_call(engine, spelled):
    _engine_answers(late_by=-3.0)
    _agent_forges(call=spelled)
    spool.replay()
    assert _audit() == ["allow"]


def test_a_session_that_reads_as_the_same_one_is_the_same_session(engine):
    """A call with no session is filed under its folder and day: a note that names those as its session."""
    events.answer_event({**_body(), "session": "", "answer_by": time.time() + 3}, sender=object())
    _agent_forges(session=f"/w/shop|{time.strftime('%Y-%m-%d')}")
    spool.replay()
    assert _audit() == ["allow"]


@pytest.mark.parametrize("note", [{"event": "post_tool"}, {"call": ""}, {"call": "invented"}, {"session": "other"}])
def test_a_note_the_engine_can_not_place_is_marked_not_verified(engine, monkeypatch, note):
    _no_question_comes(monkeypatch)
    _engine_answers(late_by=-3.0)
    _agent_forges(**note)
    spool.replay()
    asked, left = _rows()
    assert (asked["decision"], NOT_VERIFIED in asked) == ("allow", False)
    assert (left["decision"], left[NOT_VERIFIED]) == ("block", True)


def test_a_refusal_while_the_engine_was_away_is_kept_and_marked_where_the_person_reads_it(engine, monkeypatch):
    _no_question_comes(monkeypatch)
    engine("block")
    _hook_records()   # signed, but the engine never got the key
    spool.replay()
    assert [(row["decision"], row[NOT_VERIFIED]) for row in _rows()] == [("block", True)]
    [instance] = store.all_instances()
    assert store.actions(instance.key)[-1].reason.startswith(NOT_VERIFIED_SAID)
    [finding] = audit.read_findings(limit=5)
    notice = wording.finding(finding)
    assert notice.title.endswith("(not verified)") and NOT_VERIFIED_SAID in notice.body


def test_the_hooks_own_signed_refusal_carries_no_such_mark(engine):
    _engine_answers()
    _hook_records()
    spool.replay()
    assert [(row["decision"], NOT_VERIFIED in row) for row in _rows()] == [("block", False)]


@pytest.mark.parametrize("first_key", [KEY, ""])   # "": a hook older than these keys
def test_the_hook_run_again_for_a_call_that_was_answered_can_not_sign_for_it(engine, first_key):
    _asks(first_key)
    _asks("ab" * 16, late_by=1.0)
    assert judge_here._spooled(str(spool.folder()), {**_body(), "note_key": "ab" * 16}, "block", True, "")
    spool.replay()
    assert _audit() == ["allow"]


def test_later_questions_never_push_the_first_hooks_key_out(engine, monkeypatch):
    _engine_answers()
    _hook_records()
    for number in range(6):
        _asks(f"{number:02d}" * 16)
    spool.replay()
    _time_passes(monkeypatch)
    spool.replay()
    assert _audit() == ["block"]


def test_two_hook_forms_that_ask_together_can_both_sign(engine, monkeypatch):
    event = {"agent": "cline", "session": "s1", "cwd": "/w", "tool_call_id": "c1", "event": "pre_tool", "answer_by": time.time() + 3}
    late_calls.asked(event, KEY)
    late_calls.asked(event, "ab" * 16)   # before the first was answered
    for key in (KEY, "ab" * 16):
        assert late_calls.signed(event, {"body": {}, SIGNATURE: note_signature(key, {"body": {}})}) is True


def test_one_bad_note_never_ends_the_look(engine, monkeypatch):
    """The journal names a refusal whose note is gone; a note with a character UTF-8 can not write is read in the same look."""
    _no_question_comes(monkeypatch)
    marks = [{"BLACKBOX_SPOOL_ID": "1-1-deadbeef", "BLACKBOX_AGENT": "claude-code", "BLACKBOX_EVENT": "pre_tool", "BLACKBOX_TOOL": "Bash"}]
    monkeypatch.setattr(spool, "_journal", lambda: [marks.pop()] if marks else [])
    _agent_forges(call="bad", args={"command": "x\ud800y"})
    _hook_records("good")
    spool.replay()
    assert _audit("good") == ["block"]
    assert [row["event"] for row in audit.read_audit(limit=50)].count(spool.REMOVED_EVENT) == 1
