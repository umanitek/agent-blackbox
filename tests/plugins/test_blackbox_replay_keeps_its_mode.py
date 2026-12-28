"""A hook event replayed after the dashboard was away is recorded in the mode it was decided in (BB-356, BB-289;
``agent_hooks/protect/spool``, ``judge_here``, ``judge_apart``).

The replay judged every spooled event with the mode of NOW:

* refused in Block, replayed in Audit: the audit row said "block" but named no finding that refused the call, so the
  refusal never reached the protection log (BB-356);
* passed in Audit, replayed in Block: the person was told Blackbox could not stop it in time (BB-289).

The mode in a note is a claim (the agent can edit the note), and a replay asks the person nothing.

Every row here is written by the real hook runner, spool, settings writer and replay, and read back from disk.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox import ruleset as ruleset_mod
from plugins.blackbox.agent_hooks.protect import answers, events, judge_here, late_calls, recorder, runner, spool
from plugins.blackbox.agent_hooks.protect.late_calls.answered import answered_before, call_of
from plugins.blackbox.agent_hooks.protect.spool import waiting
from plugins.blackbox.guard import background as guard_background
from plugins.blackbox.guard import graph_rules
from plugins.blackbox.kernel import settings
from plugins.blackbox.kernel.agent_hosts import NOT_VERIFIED
from plugins.blackbox.kernel.config import load_blackbox_config
from plugins.blackbox.notify import wording
from plugins.blackbox.ruleset import Ruleset
from tests.waiting import wait_until

LISTED_ID = "dep:npm:easy-day-js@1.11.21"
RULES = {"npm:easy-day-js@1.11.21": {"identifier": LISTED_ID, "severity": "critical", "kind": "malware",
                                     "name": "SafeDep malicious package: npm/easy-day-js@1.11.21", "source": "public"}}
READ_RULES = ruleset_mod.get
DOWN = "http://127.0.0.1:9"   # nothing listens on the discard port
INSTALL = {"session_id": "s1", "cwd": "/tmp", "hook_event_name": "PreToolUse", "tool_name": "Bash",
           "tool_input": {"command": "npm install easy-day-js@1.11.21"}, "tool_use_id": "c1"}

pytestmark = pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="a read-only folder needs a POSIX user that is not root")


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.delenv("BLACKBOX_MODE", raising=False)
    (tmp_path / "bb").mkdir()
    (tmp_path / "hermes").mkdir()
    rules = Ruleset()
    rules.dependency = dict(RULES)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: rules)
    monkeypatch.setattr(guard_background, "review_tool", lambda *a, **k: None)
    monkeypatch.setattr(judge_here, "JOURNAL_SOCKET", str(tmp_path / "no-journal"))
    events._answered.clear()
    late_calls.reset()
    waiting.reset()
    monkeypatch.setattr(waiting, "WAIT_SECONDS", 0.0)   # no question comes later: that wait is test_blackbox_refusal_recorded_once's
    yield tmp_path
    recorder.settle(5.0)
    late_calls.reset()


def _mode(mode: str) -> None:
    assert settings.write_settings({"mode": mode})["ok"] and load_blackbox_config().mode == mode


def _hook_while_away(machine, monkeypatch, capsys, payload: dict = INSTALL) -> dict:
    """The real runner's answer to *payload*, no dashboard answering and Blackbox's folder closed to it (the sandbox)."""
    monkeypatch.setattr(runner.sys, "stdin", type("In", (), {"buffer": type("B", (), {"read": lambda self, n: json.dumps(payload).encode()})()})())
    (machine / "bb").chmod(0o500)
    try:
        runner.main(["runner.py", "claude-code", "pre_tool", DOWN])
    finally:
        (machine / "bb").chmod(0o700)
    events._answered.clear()   # the dashboard is another process: it never saw the call
    out = capsys.readouterr().out
    return json.loads(out).get("hookSpecificOutput", {}) if out.strip() else {}


def _spool_file():
    [path] = spool.folder().glob("*.json")
    return path


def _logged(machine) -> list[tuple[str, str, str]]:
    path = machine / "bb" / "protection-log.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
    return [(row["kind"], row["what"], row["agent"]) for row in rows if row["kind"] in ("refusal", "tamper")]


def _call() -> dict:
    [row] = [row for row in audit.read_audit(limit=50) if row.get("event") == "pre_tool_call"]
    return row


def _finding() -> dict:
    [row] = [row for row in audit.read_findings(limit=50) if row.get("identifier") == LISTED_ID]
    return row


@pytest.mark.parametrize("now", ["block", "audit"])
def test_a_refusal_made_in_block_reaches_the_protection_log_whatever_the_mode_is_later(machine, monkeypatch, capsys, now):
    _mode("block")
    assert _hook_while_away(machine, monkeypatch, capsys).get("permissionDecision") == "deny"
    _mode(now)
    assert spool.replay() == 1
    assert _call()["detail"]["decision"] == "block" and _call()["detail"]["blocked"] == [LISTED_ID]
    assert _logged(machine) == [("refusal", "dependency", "claude-code")]
    assert audit.protection_log.verify().state == "ok" and load_blackbox_config().mode == now


@pytest.mark.parametrize("now", ["block", "audit"])
def test_a_call_audit_let_pass_is_never_told_as_stopped_too_late(machine, monkeypatch, capsys, now):
    _mode("audit")
    assert _hook_while_away(machine, monkeypatch, capsys).get("permissionDecision") != "deny"
    _mode(now)
    assert spool.replay() == 1
    assert _call()["detail"]["decision"] == "flag" and _logged(machine) == []
    told = wording.finding(_finding())
    assert "in time" not in f"{told.title} {told.body}"


def test_a_refusal_every_mode_makes_is_logged_once_with_its_own_reason_only(machine, monkeypatch, capsys):
    """Refused in Audit for Blackbox's own protection: a listed package beside it did not refuse the call then."""
    _mode("audit")
    both = {**INSTALL, "tool_input": {"command": f"npm install easy-day-js@1.11.21; rm -rf {machine / 'bb'}"}}
    assert _hook_while_away(machine, monkeypatch, capsys, both).get("permissionDecision") == "deny"
    _mode("block")
    assert spool.replay() == 1
    assert LISTED_ID not in _call()["detail"]["blocked"] and _call()["detail"]["blocked"]
    assert {kind for kind, _what, _agent in _logged(machine)} == {"tamper"}


@pytest.mark.parametrize("wrong", [None, "", "off", 7, ["audit"]])
def test_a_refusal_whose_note_names_no_mode_still_reaches_the_protection_log(machine, monkeypatch, capsys, wrong):
    """An older hook's note has no mode, and any process of the person can write one: a refusal is then read as Block's."""
    _mode("block")
    _hook_while_away(machine, monkeypatch, capsys)
    entry = json.loads(_spool_file().read_text(encoding="utf-8"))
    entry.pop("mode", None)
    if wrong is not None:
        entry["mode"] = wrong
    _spool_file().write_text(json.dumps(entry), encoding="utf-8")
    _mode("audit")
    assert spool.replay() == 1
    assert _logged(machine) == [("refusal", "dependency", "claude-code")]


def _installed_hook(machine, command: str) -> subprocess.CompletedProcess:
    """The hook as an agent starts it: real processes, the judgement in one of its own, the mode from the saved settings."""
    agent_hooks._write_judge_here()
    script = agent_hooks.install_runner()
    refused = {**INSTALL, "tool_input": {"command": command}}
    (machine / "bb").chmod(0o500)
    try:
        done = subprocess.run([sys.executable, str(script), "claude-code", "pre_tool", DOWN], input=json.dumps(refused),
                              capture_output=True, text=True, timeout=60, check=False)
        wait_until(lambda: list(spool.folder().glob("*.json")), timeout=20, what="the refused call spooled")
    finally:
        (machine / "bb").chmod(0o700)
    assert '"deny"' in done.stdout, done.stderr
    return done


def test_the_installed_hook_writes_the_mode_it_judged_in(machine):
    _mode("block")
    _installed_hook(machine, f"rm -rf {machine / 'bb'}")
    assert json.loads(_spool_file().read_text(encoding="utf-8"))["mode"] == "block"


def test_the_installed_hooks_own_refusal_never_says_the_person_was_asked(machine, monkeypatch):
    """Nobody can be asked from the hook: its judging process called the judgement that says somebody was."""
    _mode("block")
    monkeypatch.setenv("BLACKBOX_DKG_DAEMON_URL", DOWN)   # no node answers: the package can not be checked
    done = _installed_hook(machine, "npm install left-pad@1.3.0")
    assert graph_rules.HERE_ADVICE in done.stdout and "asked the person" not in done.stdout, done.stdout


@pytest.mark.parametrize("now", ["block", "audit"])
def test_an_agent_that_edits_the_mode_in_its_note_does_not_take_its_refusal_off_the_log(machine, monkeypatch, capsys, now):
    """The note is the agent's to write: a refusal the mode in it would not have made is judged again in Block."""
    _mode("block")
    assert _hook_while_away(machine, monkeypatch, capsys).get("permissionDecision") == "deny"
    entry = json.loads(_spool_file().read_text(encoding="utf-8"))
    _spool_file().write_text(json.dumps({**entry, "mode": "audit"}), encoding="utf-8")
    _mode(now)
    assert spool.replay() == 1
    detail = _call()["detail"]
    assert (detail["decision"], detail["blocked"], detail["tool_call_id"]) == ("block", [LISTED_ID], INSTALL["tool_use_id"])
    assert _logged(machine) == [("refusal", "dependency", "claude-code")]


@pytest.mark.parametrize("claimed", ["block", "audit"])
def test_a_replay_never_asks_the_person_about_a_call_that_ended_long_ago(machine, monkeypatch, capsys, claimed):
    _mode("block")
    monkeypatch.setenv("BLACKBOX_DKG_DAEMON_URL", DOWN)
    monkeypatch.setattr(ruleset_mod, "get", READ_RULES)
    (machine / "bb" / "ruleset.json").touch(mode=0)   # closed, as the sandbox closes it: the package can not be checked
    unchecked = {**INSTALL, "tool_input": {"command": "npm install left-pad@1.3.0"}}
    assert _hook_while_away(machine, monkeypatch, capsys, unchecked).get("permissionDecision") == "deny"
    entry = json.loads(_spool_file().read_text(encoding="utf-8"))
    _spool_file().write_text(json.dumps({**entry, "mode": claimed}), encoding="utf-8")
    asked = []
    monkeypatch.setattr(graph_rules.shields, "ask_once", lambda *a, **k: asked.append(a) or graph_rules.shields.ASK_WAITING)
    assert spool.replay() == 1
    assert asked == [] and _call()["detail"]["decision"] == "block" and _call()["detail"]["blocked"]


# -- a call the engine was asked about, whose own hook signed its note ---------------------------------------------------

def _asked_then_refused_by_the_hook(machine, monkeypatch, capsys, engine_mode: str, note_mode: str) -> None:
    """The engine answers in *engine_mode*, the answer never arrives, and the hook refuses in *note_mode*: its own signed note."""
    sent = []
    monkeypatch.setattr(judge_here, "ask", lambda url, body, deadline=0.0: sent.append(dict(body)) or (_ for _ in ()).throw(TimeoutError))
    _mode(note_mode)
    assert _hook_while_away(machine, monkeypatch, capsys).get("permissionDecision") == "deny"
    monkeypatch.setattr(events, "_from_sender", lambda event, sender: (event, ""))   # proven in test_blackbox_agent_hook_sender_check
    _mode(engine_mode)
    events.answer_event({**sent[0], "answer_by": time.time() + 3}, sender=object())
    assert recorder.settle(5.0)


def _rows() -> list[dict]:
    assert recorder.settle(5.0)
    return [row["detail"] for row in reversed(audit.read_audit(limit=50)) if row.get("event") == "pre_tool_call"]


@pytest.mark.parametrize("now", ["block", "audit"])
def test_a_signed_refusal_after_the_engines_answer_is_judged_in_the_mode_it_was_made_in(machine, monkeypatch, capsys, now):
    """The second judgement of a call the engine already answered: judged in the mode of now, Audit named no reason for it."""
    _asked_then_refused_by_the_hook(machine, monkeypatch, capsys, engine_mode="audit", note_mode="block")
    _mode(now)
    assert spool.replay() == 1
    engines, hooks = _rows()
    assert engines["decision"] == "flag" and NOT_VERIFIED not in hooks
    assert (hooks["decision"], hooks["blocked"], hooks["tool_call_id"]) == ("block", [LISTED_ID], INSTALL["tool_use_id"])
    assert _logged(machine) == [("refusal", "dependency", "claude-code")]


def test_a_signed_note_whose_mode_was_edited_is_dropped(machine, monkeypatch, capsys):
    _asked_then_refused_by_the_hook(machine, monkeypatch, capsys, engine_mode="audit", note_mode="block")
    entry = json.loads(_spool_file().read_text(encoding="utf-8"))
    assert entry["mode"] == "block" and entry[answers.SIGNATURE]
    _spool_file().write_text(json.dumps({**entry, "mode": "audit"}), encoding="utf-8")
    assert spool.replay() == 0
    assert [row["decision"] for row in _rows()] == ["flag"]


@pytest.mark.parametrize("claimed", ["block", "audit"])
def test_a_note_the_engine_was_never_asked_about_stays_not_verified_in_either_judgement(machine, monkeypatch, capsys, claimed):
    _mode("block")
    _hook_while_away(machine, monkeypatch, capsys)
    entry = json.loads(_spool_file().read_text(encoding="utf-8"))
    _spool_file().write_text(json.dumps({**entry, "mode": claimed}), encoding="utf-8")
    assert spool.replay() == 1
    assert _call()["detail"][NOT_VERIFIED] is True and _call()["detail"]["blocked"] == [LISTED_ID]
    session = _call()["detail"]["session_id"]
    assert answered_before(session, call_of(events.validate(entry["body"]))) is None   # no answer to the call, should its hook still ask
