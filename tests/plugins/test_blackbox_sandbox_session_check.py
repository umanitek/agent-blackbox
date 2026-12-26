"""At each agent session start, the DASHBOARD (outside every sandbox) asks the operating system whether the agent's
process really runs inside Blackbox's sandbox (DEC-265's guard; security review, section H3).

* one shared answer type for every OS (``platform.sandbox_check.SandboxCheck``): SANDBOXED, NOT_SANDBOXED or
  COULD_NOT_TELL, and only SANDBOXED counts as sandboxed (LES-159); an OS without its half answers COULD_NOT_TELL
  (LES-160), never a pass;
* the process asked is the one holding the hook event's connection (``who_asks``), never a pid a body names; a hook
  inside the sandbox could not ask (it would get COULD_NOT_TELL), so the check runs in the dashboard;
* for an agent the person sandboxes: NOT_SANDBOXED is recorded HIGH, COULD_NOT_TELL medium; in Block mode either
  refuses that session's tool calls (the agent is told to start again from a new terminal); in Audit it is recorded
  only; an agent the person does not sandbox is not checked.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.dashboard.shields_routes import api_routes
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import alerts, changes, sandbox
from plugins.blackbox.shields.files.sandbox import platform, session_check
from plugins.blackbox.shields.files.sandbox.platform import sandbox_check
from plugins.blackbox.shields.files.sandbox.platform.sandbox_check import SandboxCheck


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    state = {"mode": "block", "shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    changes.reset()
    session_check.reset()
    yield state
    session_check.reset()
    changes.reset()


@pytest.fixture
def answer(monkeypatch):
    asked: list[int] = []
    result = {"value": SandboxCheck.SANDBOXED}

    def ask(pid, reference_pid=None, *, digests=(), started=None):
        asked.append(pid)
        result["digests"], result["started"] = frozenset(digests), started
        return result["value"]
    monkeypatch.setattr(platform, "process_is_sandboxed", ask)
    monkeypatch.setattr(platform, "process_started", lambda pid: 1.0)   # a made-up pid: give it a start time
    return result, asked


def test_only_sandboxed_counts_and_an_os_without_its_half_could_not_tell():
    assert [each.sandboxed for each in SandboxCheck] == [True, False, False]
    assert sandbox_check.not_told(4242) is SandboxCheck.COULD_NOT_TELL
    assert callable(platform.process_is_sandboxed)


def test_a_sandboxed_session_is_left_alone(answer):
    _result, asked = answer
    assert session_check.check("claude-code", "s-1", 4242) is SandboxCheck.SANDBOXED and asked == [4242]
    assert session_check.refusal("claude-code", "s-1") is None and session_check.records() == []


@pytest.mark.parametrize("value, severity", [(SandboxCheck.NOT_SANDBOXED, "high"), (SandboxCheck.COULD_NOT_TELL, "medium")])
def test_a_session_outside_or_unproven_is_recorded_and_refused_in_block(answer, entry, value, severity):
    answer[0]["value"] = value
    assert session_check.check("claude-code", "s-1", 4242) is value
    [alert] = [each for each in alerts.alerts() if each["kind"] == "agent-outside-sandbox"]
    assert alert["severity"] == severity and alert["agent"] == "claude-code"
    finding = session_check.refusal("claude-code", "s-1")
    assert finding is not None and "new terminal" in finding["advice"]
    assert session_check.refusal("claude-code", "s-2") is None          # another session of the agent
    entry["mode"] = "audit"
    assert session_check.refusal("claude-code", "s-1") is None          # Audit: recorded only


def test_no_process_named_could_not_tell_without_asking(answer):
    _result, asked = answer
    assert session_check.check("claude-code", "s-1", 0) is SandboxCheck.COULD_NOT_TELL and asked == []


def test_an_agent_the_person_does_not_sandbox_is_not_checked(answer):
    _result, asked = answer
    assert session_check.check("codex", "s-1", 4242) is None and asked == []


def test_the_dashboard_asks_about_the_hook_process_named_while_its_request_was_open(answer, monkeypatch):
    result, asked = answer
    monkeypatch.setattr(sandbox, "guard_path_block", lambda: None)
    monkeypatch.setattr(platform, "process_started", lambda pid: None)   # gone by now: the start time handed over counts
    api_routes._guard_at_session_start(agent_hooks.SessionStart("claude-code", "s-1", 5151, 1234.5))
    assert asked == [5151] and result["started"] == 1234.5


def test_a_refused_session_s_tool_call_is_blocked_by_the_hook_judge(monkeypatch):
    from plugins.blackbox.agent_hooks.observe import session_start
    from plugins.blackbox.agent_hooks.protect import events, runner
    finding = {"identifier": "agent-outside-sandbox", "category": "fileaccess", "severity": "high", "title": "t",
               "matched": "agent-outside-sandbox", "advice": "Start it again from a new terminal.", "fields": {}}
    monkeypatch.setattr(session_start, "_refusal", lambda agent, session, _unplaced: finding if session == "s-out" else None)
    payload = {"session_id": "s-out", "cwd": "/tmp", "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": "ls"}, "tool_use_id": "t1"}
    events._answered.clear()
    answer = events._verdict(events.validate(runner.summary("claude-code", "pre_tool", payload)))
    assert answer["decision"] == "block" and "new terminal" in answer["message"]



# -- BB-110: the check is asked with what it needs, or every answer is COULD_NOT_TELL ---------------------------------
# The shared signature is process_is_sandboxed(pid, reference_pid=None, *, digests=(), started=None): no digests answers
# COULD_NOT_TELL on both OSes, which Block mode refuses: every sandboxed agent would be refused.

def test_the_check_is_given_every_profile_digest_rendered_for_the_agent_and_the_start_time(answer, monkeypatch):
    from plugins.blackbox.shields.files import mode as files_mode
    from plugins.blackbox.shields.files.sandbox import profiles
    result, _asked = answer
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    own = profiles.digest_of(str(sandbox.agent_profile("claude-code")))
    assert own and own in profiles.digests_for("claude-code")
    assert profiles.digests_for("codex") == frozenset() or own not in profiles.digests_for("codex")
    monkeypatch.setattr(platform, "process_started", lambda pid: 1234.5 if pid == 4242 else None)
    session_check.check("claude-code", "s-1", 4242)
    assert own in result["digests"] and result["started"] == 1234.5


def test_a_process_whose_start_can_not_be_read_could_not_tell_without_asking(answer, monkeypatch):
    _result, asked = answer
    monkeypatch.setattr(platform, "process_started", lambda pid: None)
    assert session_check.check("claude-code", "s-1", 4242) is SandboxCheck.COULD_NOT_TELL and asked == []


REAL_CHECK = getattr(platform._this_os, "process_is_sandboxed", None) is not None


@pytest.mark.skipif(sys.platform != "darwin" or not REAL_CHECK,
                    reason="the real check: macOS with the platform's process_is_sandboxed (eng/everyday-seatbelt-max)")
def test_the_real_check_finds_an_agent_the_launcher_started_inside_and_a_plain_process_outside(entry, tmp_path):
    from plugins.blackbox.shields.files import mode as files_mode
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    fake = tmp_path / "fakebin"
    fake.mkdir()
    agent = fake / "claude"
    agent.write_text("#!/bin/sh\necho $$\nexec /bin/sleep 30\n", encoding="utf-8")
    agent.chmod(0o755)
    env = {**os.environ, "PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin"}
    env.pop("BLACKBOX_AGENT_SANDBOX", None)
    inside = subprocess.Popen(["claude"], stdout=subprocess.PIPE, text=True, env=env)
    outside = subprocess.Popen(["/bin/sleep", "30"])
    try:
        pid = int(inside.stdout.readline())
        assert session_check.check("claude-code", "s-in", pid) is SandboxCheck.SANDBOXED
        assert session_check.check("claude-code", "s-out", outside.pid) is SandboxCheck.NOT_SANDBOXED
    finally:
        for process in (inside, outside):
            process.kill()
            process.wait(timeout=10)


def test_a_profile_changed_after_blackbox_wrote_it_gives_no_digest(entry):
    """K6: a digest is recomputed from the profile's text, never trusted from its own marker line."""
    from plugins.blackbox.shields.files import mode as files_mode
    from plugins.blackbox.shields.files.sandbox import profiles
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    own = sandbox.agent_profile("claude-code")
    marked = profiles.digest_of(str(own))
    assert marked in profiles.digests_for("claude-code")
    own.write_text(own.read_text(encoding="utf-8") + "(allow default)\n", encoding="utf-8")   # the marker kept
    assert marked not in profiles.digests_for("claude-code")


def _exported(profile) -> str:
    """The BLACKBOX_SANDBOX_PROFILE the launcher's pick_profile lines export for *profile* (a real /bin/sh)."""
    import subprocess
    from plugins.blackbox.shields.files.sandbox.platform import posix_scripts
    from plugins.blackbox.shields.files.sandbox.platform import PROFILE_SUFFIX, ONCE_SUFFIX
    script = f"profile={posix_scripts.quote_shell(str(profile))}\ncd /\n" \
             f"{posix_scripts.pick_profile(posix_scripts.Suffixes(PROFILE_SUFFIX, ONCE_SUFFIX))}" \
             'printf %s "$BLACKBOX_SANDBOX_PROFILE"'
    return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=10, check=True).stdout


def test_the_launcher_exports_the_verified_digest_and_none_for_an_edited_profile(entry):
    """Re-review M / DEC-286: the launcher's exported digest is the one formula (verified_digest), recomputed from the
    text it runs, never read from the marker line; an agent's profile and the shared policy alike."""
    from plugins.blackbox.shields.files import mode as files_mode
    from plugins.blackbox.shields.files.sandbox import profiles
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    own, shared = sandbox.agent_profile("claude-code"), sandbox.profile_path()
    assert _exported(own) == f"{own}#{profiles.verified_digest(str(own), 'claude-code')}" and not _exported(own).endswith("#")
    assert _exported(shared) == f"{shared}#{profiles.verified_digest(str(shared))}" and not _exported(shared).endswith("#")
    own.write_text(own.read_text(encoding="utf-8") + "(allow default)\n", encoding="utf-8")   # the marker kept
    assert _exported(own) == f"{own}#"


def test_one_start_time_definition_for_every_os_half_and_the_caller():
    """Security review L1: the caller hands psutil's create_time; each OS half pins the pid with the SAME definition
    (sandbox_check.process_started, within START_TOLERANCE_SECONDS), never its own clock (Linux's /proc ticks)."""
    import os
    from plugins.blackbox.agent_hooks.observe import asker
    from plugins.blackbox.shields.files.sandbox.platform import sandbox_check
    me = os.getpid()
    seen = sandbox_check.process_started(me)
    assert seen is not None and asker._create_time(me) == seen
    assert sandbox_check.START_TOLERANCE_SECONDS == 0.02
    assert sandbox_check.same_process(me, seen) and sandbox_check.same_process(me, seen + 0.019)
    assert not sandbox_check.same_process(me, seen + 0.05) and not sandbox_check.same_process(me, None)
    assert not sandbox_check.same_process(2 ** 22 + 7, seen)   # no such process
    assert platform.process_started is sandbox_check.process_started
