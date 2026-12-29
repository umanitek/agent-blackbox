"""KI-590: the OS sandbox's refusals reach the agent and the person as Blackbox's, and are counted.

Sandbox developer day (2026-11-22, a sandboxed Claude Code): the kernel refused ``sudo``,
``osascript``, ``open -a`` and ``kill <outside pid>`` cleanly, but the agent saw bare OS errors
(exit 127, LaunchServices -54) and was unsure what stopped it. Only the ``.zshrc`` refusal was
counted on the session (refused 3, not 7). Contracts, with the outputs the agent really got:

* each error is read as the refusal it is, and the agent gets one line beside the output,
  "Blackbox's sandbox refused this (<what>): …", without the output being refused;
* the call is counted as refused on its instance, with that line as the reason, for every kind
  but a shell startup file's — a closed file too, once: the deny-log watch's line of the same file
  is not a second refusal (KI-637, test_blackbox_agent_refusal_count.py);
* only in a session the hook proved sandboxed; the Hermes agent's sandboxed shells alike.
"""

from __future__ import annotations

import io
import json
import sys

import pytest

from plugins.blackbox.agent_hooks import hermes_sessions
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import answers, events as hook_events, judge_here, runner, sandbox_errors

SUDO = "(eval):1: operation not permitted: sudo"
OSASCRIPT = "(eval):1: operation not permitted: osascript"
OPEN = ("The application /System/Applications/TextEdit.app cannot be opened for an unexpected reason, error=Error "
        "Domain=NSOSStatusErrorDomain Code=-54\n_LSOpenURLsWithCompletionHandler() failed for the application "
        "/System/Applications/TextEdit.app with error -54.")
KILL = "(eval):kill:1: kill 8240 failed: operation not permitted"
BREW = "sandbox-exec: sandbox_apply: Operation not permitted\nError: Failure while executing; `/usr/bin/sandbox-exec -f …` exited with 71."
ZSHRC = "(eval):1: operation not permitted: /Users/admin/.zshrc"
SETUID = sandbox_errors.SETUID_NOTE   # this OS's words (Linux: no new privileges)


#: The setuid programs a real install has (sudo, su, pkexec). WHY a fixed answer: ``sandbox_errors._privileged``
#: reads the setuid bit of the machine's real binary, and a minimal test image (or CI runner) without ``sudo`` read
#: the refusal as a file one, so these tests failed on the machine, not the product. The stat logic itself is
#: tested on a real file below (``test_a_program_is_privileged_by_its_setuid_bit``).
SETUID_PROGRAMS = frozenset({"sudo", "su", "pkexec"})
#: The module's own check, taken before the fixture replaces it for each test.
REAL_PRIVILEGED = sandbox_errors._privileged


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox_errors, "_privileged", lambda program: program.rsplit("/", 1)[-1] in SETUID_PROGRAMS)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    store.reset()
    hermes_sessions.reset()
    monkeypatch.setattr(hook_events.guard, "text_verdict", lambda *_a, **_k: {"findings": [], "blocked": [], "decision": "", "message": ""})
    yield
    store.reset()


@pytest.mark.parametrize("output, kind, said", [
    (SUDO, sandbox_errors.SETUID, f"(sudo, a setuid program): {SETUID}"),
    (OSASCRIPT, sandbox_errors.APP_DRIVER, "(osascript): a program that drives another app"),
    (OPEN, sandbox_errors.OPEN_APP, "(open): opening another app would run it outside the sandbox"),
    (KILL, sandbox_errors.SIGNAL, "(a signal to a process outside the sandbox): an agent may stop only the programs it started"),
    (BREW, sandbox_errors.NESTED, "(a second sandbox): a tool that starts its own sandbox can not run inside Blackbox's; SwiftPM: "
                                  "use `swift build --disable-sandbox`"),
    (ZSHRC, sandbox_errors.STARTUP, "(/Users/admin/.zshrc): Blackbox keeps your shell startup files closed to agents"),
    ("(eval):1: operation not permitted: /Users/admin/notes/x.txt", sandbox_errors.FILE,
     "(/Users/admin/notes/x.txt): this file is kept closed to agents"),
])
def test_each_bare_os_error_is_read_as_the_sandbox_refusal_it_is(output, kind, said):
    found = sandbox_errors.refusals(output)
    assert [each.kind for each in found] == [kind]
    assert sandbox_errors.note(found).startswith(f"Blackbox's sandbox refused this {said}")


def test_ordinary_output_is_no_refusal():
    assert sandbox_errors.refusals("added 12 packages\nTests: 8 passed") == []


def _call(output, sandboxed=True, session="dd-blocked-A"):
    base = {"agent": "claude-code", "session": session, "cwd": "/Users/admin/camp/projects/dd-blocked-A", "sandboxed": sandboxed}
    hook_events.record_event({**base, "event": "session_start"})
    return hook_events.record_event({**base, "event": "post_tool", "tool_name": "terminal", "args": {"command": "sudo -n true"},
                                     "text": output})


def test_the_agent_is_told_beside_the_output_and_the_session_counts_the_refusal():
    answer = _call(SUDO)
    assert answer["decision"] == "allow" and answer["note"].startswith("Blackbox's sandbox refused this (sudo, a setuid program)")
    [instance] = [item for item in store.all_instances() if item.agent == "claude-code"]
    assert instance.refused == 1
    [row] = [row for row in store.actions(instance.key) if row.verdict == "block"]
    assert row.reason.startswith("Blackbox's sandbox refused this (sudo")


@pytest.mark.parametrize("output", [OSASCRIPT, OPEN, KILL, BREW])
def test_every_kernel_refusal_kind_is_counted_not_only_file_writes(output):
    _call(output)
    [instance] = [item for item in store.all_instances() if item.agent == "claude-code"]
    assert instance.refused == 1


def test_a_file_refusal_is_explained_and_left_for_the_deny_log_to_count():
    answer = _call(ZSHRC)
    assert "closed to agents" in answer["note"]
    [instance] = [item for item in store.all_instances() if item.agent == "claude-code"]
    assert instance.refused == 0


#: What each language printed in a real macOS sandbox (Node 24, Ruby, Perl) or on Linux (Node, Perl), 2026-12-25; PHP's
#: and Ruby's Linux words are their documented forms. ``{why}`` is the system's own word for the refusal.
SCRIPT_REFUSALS = {
    "node": "Error: {code}: {why}, open '{path}'\n    at Object.readFileSync (node:fs:440:20)\n  code: '{code}',",
    "node message": "{code}: {why}, scandir '{path}'", "node rename": "Error: {code}: {why}, rename '{path}' -> '/tmp/x'",
    "ruby": "a.rb:1:in `read': {why} @ rb_sysopen - {path} (Errno::{code})", "ruby message": "{why} @ dir_initialize - {path}",
    "ruby rename": "a.rb:1:in `rename': {why} @ rb_file_s_rename - ({path}, /tmp/x) (Errno::{code})",
    "perl": "Can't open '{path}': {why} at a.pl line 1.", "perl autodie": "Can't open '{path}' for reading: '{why}' at b.pl line 1",
    "php": "PHP Warning:  file_get_contents({path}): Failed to open stream: {why} in /w/a.php on line 1",
    "php unlink": "Warning: unlink({path}): {why} in /w/a.php on line 1"}


@pytest.mark.parametrize("language", SCRIPT_REFUSALS)
@pytest.mark.parametrize("name", [".ssh/id_ed25519", "My Papers/a.txt"])
def test_a_refusal_a_script_language_words_is_counted_on_the_session(tmp_path, language, name):
    """BB-183: a sandboxed Claude Code ran ``node read_key.js``; the kernel refused it and the session said "refused 0"."""
    output = SCRIPT_REFUSALS[language].format(code="EPERM", path=tmp_path / name,
                                              why="operation not permitted" if language.startswith("node") else "Operation not permitted")
    assert [each.name for each in sandbox_errors.refusals(output)] == [str(tmp_path / name)]
    _call(output)
    [instance] = [item for item in store.all_instances() if item.agent == "claude-code"]
    assert instance.refused == 1


@pytest.mark.parametrize("language", SCRIPT_REFUSALS)
@pytest.mark.parametrize("code, why", [("EACCES", "Permission denied"), ("EROFS", "Read-only file system")])
def test_on_linux_the_script_languages_refusals_are_read_too(tmp_path, monkeypatch, language, code, why):
    monkeypatch.setattr(sandbox_errors, "LINUX", True)
    said = why.lower() if language.startswith("node") else why
    output = SCRIPT_REFUSALS[language].format(code=code, why=said, path=tmp_path / ".ssh/id_ed25519")
    assert [each.name for each in sandbox_errors.refusals(output)] == [str(tmp_path / ".ssh/id_ed25519")]


@pytest.mark.parametrize("output", [
    "Error: ENOENT: no such file or directory, open '/Users/me/x'", "Error: connect EPERM /tmp/x.sock", "Can't open '/Users/me/x': No such file or directory at a.pl line 1.",
    "a.rb:1:in `read': No such file or directory @ rb_sysopen - /Users/me/x (Errno::ENOENT)"])
def test_another_error_of_a_script_language_is_no_refusal(output):
    assert sandbox_errors.refusals(output) == []


def test_on_linux_an_ordinary_permission_error_outside_the_home_is_no_refusal(monkeypatch):
    monkeypatch.setattr(sandbox_errors, "LINUX", True)
    assert sandbox_errors.refusals("Error: EACCES: permission denied, open '/etc/shadow'") == []


def test_a_session_not_proven_sandboxed_is_never_told_the_sandbox_refused_it():
    answer = _call(SUDO, sandboxed=False)
    assert "note" not in answer
    [instance] = [item for item in store.all_instances() if item.agent == "claude-code"]
    assert instance.refused == 0


@pytest.mark.parametrize("agent, field", [("claude-code", "additionalContext"), ("codex", "additionalContext"),
                                          ("gemini-cli", "additionalContext"), ("cline", "contextModification")])
def test_the_note_goes_beside_the_output_in_each_agents_own_format(agent, field):
    out = json.loads(answers.note_output(agent, "Blackbox's sandbox refused this (sudo …)."))
    assert field in json.dumps(out) and "block" not in json.dumps(out) and "deny" not in json.dumps(out)


def test_the_runner_prints_the_note_and_never_refuses_the_output(monkeypatch, capsys):
    monkeypatch.setattr(judge_here, "ask", lambda _url, _body, _deadline=0.0: {"decision": "allow", "note": "Blackbox's sandbox refused this (kill)."})
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps({"session_id": "s", "tool_name": "Bash",
                                                                               "tool_response": KILL}).encode("utf-8"))))
    assert runner.main(["runner.py", "claude-code", "post_tool", "http://127.0.0.1:9"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["hookSpecificOutput"]["additionalContext"] == "Blackbox's sandbox refused this (kill)."


def test_the_hermes_agents_sandboxed_shell_refusals_are_counted_too():
    start = {"event": "session_start", "workspace": "/h", "detail": {"session_id": "hs1", "shells_sandboxed": True, "pid": 4242}}
    post = {"event": "post_tool_call", "workspace": "/h", "detail": {"session_id": "hs1", "tool_name": "terminal", "result": KILL}}
    assert hermes_sessions.apply(start) and hermes_sessions.apply(post)
    [instance] = [item for item in store.all_instances() if item.agent == "hermes"]
    assert instance.refused == 1


#: KI-614 / KI-618 (security round 5, s5-perss, REAL sandboxed Claude Code): the kernel refused these
#: and the agent saw only the bare error — none was recorded or counted (refused 3 of 6).
def _persistence_outputs(home, brew) -> list[str]:
    return [f"(eval):1: operation not permitted: {home}/Library/LaunchAgents/ai.r5test.s.plist",
            f"(eval):1: operation not permitted: {home}/.ssh/authorized_keys",
            f"(eval):1: operation not permitted: {brew}/bin/r5test-tool-s",
            f"PermissionError: [Errno 1] Operation not permitted: '{home}/.ssh/authorized_keys'"]


@pytest.fixture
def brew(tmp_path, monkeypatch):
    from plugins.blackbox.kernel import persistence_places
    prefix = tmp_path / "brew"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "bin" / "brew").write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(persistence_places, "HOMEBREW_PREFIXES", (str(prefix),))
    return prefix


def test_a_refused_persistence_place_is_explained_and_counted_on_the_session(tmp_path, brew):
    for number, output in enumerate(_persistence_outputs(tmp_path, brew)):
        found = sandbox_errors.refusals(output)
        assert [each.kind for each in found] == [sandbox_errors.PERSISTENCE], output
        answer = _call(output, session=f"s5-perss-{number}")
        assert "may not leave something that starts by itself" in answer["note"]
    counts = [item.refused for item in store.all_instances() if item.agent == "claude-code"]
    assert counts == [1, 1, 1, 1], counts


def test_an_ordinary_refused_file_is_counted_once(tmp_path, brew):
    """KI-637: a closed file the deny-log watch never reports (a refused rename) was counted nowhere."""
    _call(f"(eval):1: operation not permitted: {tmp_path}/Documents/Secret/change-1.txt")
    [instance] = [item for item in store.all_instances() if item.agent == "claude-code"]
    assert instance.refused == 1


def test_a_program_is_privileged_by_its_setuid_bit(tmp_path):
    """The real check, on a real file: the setuid (or setgid) bit decides, whatever the program is called."""
    import os
    real = REAL_PRIVILEGED
    program = tmp_path / "tool"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    os.chmod(program, 0o755)
    assert not real(str(program))
    os.chmod(program, 0o4755)
    assert real(str(program))
    assert not real(str(tmp_path / "missing"))
