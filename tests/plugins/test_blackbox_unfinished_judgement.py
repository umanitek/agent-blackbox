"""A judgement that did not finish is never a clean answer (``guard.judgement``, ``detection.command_line.unread``).

Contracts, on every way into a judgement (the Hermes hook, the verdict other runtimes ask for, the coding agents'
events and their hook runner):

* whichever one check fails on a call, that call is refused — in Block mode for every check, in Audit too for the
  checks that refuse in every mode — and the other checks' findings are kept;
* a check that fails on a plain call as well is broken: the agent keeps working and the person is told once;
* whatever raises outside the checks refuses the call, unless a plain call can not be judged either;
* no text, shape or depth of arguments ends as an allow nobody explained.
"""

from __future__ import annotations

import json
import random

import pytest

from plugins.blackbox import audit, detection, guard, ruleset, shields, watch
from plugins.blackbox.agent_hooks.protect import events, runner
from plugins.blackbox.detection import detectors
from plugins.blackbox.guard import background, dependency_files, hooks, judgement
from plugins.blackbox.guard.judgement import failure
from plugins.blackbox.kernel import config
from plugins.blackbox.kernel.agent_hosts import BY_ID
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so a long patch's last file must refuse."""
    protect_shell_startup(monkeypatch)

ODD = "odd-text"
LISTED = "npm:left-pad@6.6.6"


def _rules() -> ruleset.Ruleset:
    rules = ruleset.Ruleset()
    rules.dependency = {LISTED: {"identifier": "dep:" + LISTED, "severity": "critical", "kind": "malware", "name": "listed", "source": "public"}}
    return rules


def _home(tmp_path, monkeypatch, mode: str) -> None:
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True, exist_ok=True)
    rules = _rules()
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: rules)
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode=mode, report=False))


@pytest.fixture(params=["audit", "block"])
def mode(request, tmp_path_factory, monkeypatch):
    _home(tmp_path_factory.mktemp("home"), monkeypatch, request.param)
    return request.param


def _odd(real):
    """*real*, except that it fails on a call that holds :data:`ODD`."""
    def check(*args, **kwargs):
        if any(ODD in str(arg) for arg in args):
            raise RuntimeError("unreadable")
        return real(*args, **kwargs)
    return check


DETECTORS = ["detect_escalation", "detect_dependency", "_injection_findings", "detect_fileaccess", "detect_skill", "detect_ioc",
             "detect_token_approvals", "detect_secret_exposure", "detect_exchange_key_misdirection", "detect_keychain_access",
             "detect_app_runner", "detect_quarantine_removal", "detect_backup_exclusion"]
GUARDS = {"detect_custom_fileaccess": detection, "detect_guard_tamper": detection, "detect_hook_switch_off": detection,
          "detect_persistence_write": detection, "detect_privileged_write": detection, "detect_elevation": detection,
          "_kill_list_findings": judgement, "check": watch, "before_call": dependency_files}
EVERY_MODE = {"detect_custom_fileaccess", "detect_guard_tamper", "detect_hook_switch_off", "detect_persistence_write"}
CHECKS = [(name, detectors) for name in DETECTORS] + list(GUARDS.items())


@pytest.mark.parametrize("name,module", CHECKS, ids=[name for name, _module in CHECKS])
def test_whichever_check_fails_on_a_call_that_call_is_refused(mode, monkeypatch, name, module):
    monkeypatch.setattr(module, name, _odd(getattr(module, name)))
    verdict = guard.tool_call_verdict("terminal", {"command": f"ls {ODD}"})
    assert verdict["decision"] == ("block" if mode == "block" or name in EVERY_MODE else "flag"), verdict
    assert "could not read" in json.dumps(verdict["findings"])
    assert guard.tool_call_verdict("terminal", {"command": "ls"})["decision"] == ""


def test_the_list_of_checks_above_is_every_check_of_a_judgement(mode, monkeypatch):
    asked = []
    real = detection.run_call_check
    for module in (detection, detectors, shields):
        monkeypatch.setattr(module, "run_call_check", lambda label, *rest, **more: (asked.append(label), real(label, *rest, **more))[1])
    guard.tool_call_verdict("terminal", {"command": "ls"})
    named = {"injection": "_injection_findings", "kill_list": "_kill_list_findings", "watch": "check", "dependency_files": "before_call"}
    assert {named.get(label, label) for label in asked if not label.startswith("shield ") and label != "unread text"} == {name for name, _module in CHECKS}


def test_the_other_checks_findings_are_kept(mode, monkeypatch):
    monkeypatch.setattr(detectors, "detect_ioc", _odd(detectors.detect_ioc))
    found = guard.tool_call_verdict("terminal", {"command": f"npm install left-pad@6.6.6; ls {ODD}"})
    assert "dep:" + LISTED in {finding["identifier"] for finding in found["findings"]}


def test_a_check_broken_for_every_call_lets_the_agent_work_and_is_told_once(mode, monkeypatch):
    told = []
    monkeypatch.setattr(audit, "record", lambda **row: told.append(row))

    def broke(*_args, **_kwargs):
        raise NameError("broken")
    monkeypatch.setattr(detectors, "detect_dependency", broke)
    for _ in range(3):
        assert guard.tool_call_verdict("terminal", {"command": "npm install x"})["decision"] == ""
    broken = [row for row in told if row["event"] == "guard_broken"]
    assert len(broken) == 1 and broken[0]["findings"][0]["severity"] == "high"
    failure.broken("detector detect_dependency", "OSError")   # another cause is told at once: one never hides another
    failure.broken("detector detect_dependency", "NameError")
    errors = [row["detail"]["error"] for row in told if row["event"] == "guard_broken"]
    assert errors[0].startswith("NameError at ") and errors[1:] == ["OSError", "NameError"]   # a cause named apart is apart


def test_two_faults_of_one_class_in_different_places_are_each_told(mode, monkeypatch):
    """The cause is the check, the error's class AND where it was raised: one fault never mutes another for an hour."""
    told = []
    monkeypatch.setattr(audit, "record", lambda **row: told.append(row))

    def first():
        raise KeyError("one")

    def second():
        raise KeyError("two")
    for fault in (first, second, first):
        try:
            fault()
        except KeyError as error:
            failure.broken("the judgement", error)
    places = [row["detail"]["error"] for row in told if row["event"] == "guard_broken"]
    assert len(places) == 2 and places[0] != places[1] and all(place.startswith("KeyError at ") for place in places)


def test_a_deeply_nested_command_is_refused_without_a_false_alarm(mode, monkeypatch):
    told = []
    monkeypatch.setattr(audit, "record", lambda **row: told.append(row))
    for depth in (330, 2_000):
        command = "echo " + '"$(echo ' * depth + "x" + ')"' * depth
        assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block"
    assert [row for row in told if row["event"] == "guard_broken"] == []


def test_a_listed_package_is_found_wherever_it_stands_in_a_long_command(mode):
    command = "echo " + "a " * 60_000 + "\nnpm install left-pad@6.6.6\necho " + "b " * 60_000
    found = guard.tool_call_verdict("terminal", {"command": command})
    assert "dep:" + LISTED in {finding["identifier"] for finding in found["findings"]}


def _patch(files: list[tuple[str, str]]) -> dict:
    lines = [f"*** Update File: {path}\n@@\n-old\n+{text}\n" for path, text in files]
    return {"agent": "codex", "event": "pre_tool", "tool_name": "apply_patch", "args": {"patch": "*** Begin Patch\n" + "".join(lines) + "*** End Patch"}}


def test_every_file_of_a_patch_is_judged_on_its_own_lines(mode, monkeypatch):
    far = runner.summary("codex", "pre_tool", {"tool_name": "apply_patch", "tool_input": {"input": _patch([("src/a.py", "x" * 250_000), ("~/.zshrc", "y")])["args"]["patch"]}})
    assert events.judge(far)[0]["decision"] == "block"   # the last file of a long patch
    asked = []
    real = guard.tool_call_verdict
    monkeypatch.setattr(events.guard, "tool_call_verdict", lambda **call: (asked.append(call), real(**call))[1])
    events.judge(_patch([(f"src/{number}.py", f"line {number}") for number in range(40)]))
    each = [call["args"] for call in asked if call["tool_name"] == "write_file"]
    assert [call["path"] for call in each] == [f"src/{number}.py" for number in range(40)]
    assert all(call["patch"].count("*** Update File") == 1 for call in each)   # what differs, never the whole again


OUTSIDE = [(hooks.graph_rules, "detection_rules"), (hooks.reporting, "_flag_worthy"), (hooks, "_split"), (hooks, "raw_findings")]


@pytest.mark.parametrize("module,name", OUTSIDE, ids=[name for _module, name in OUTSIDE])
def test_whatever_fails_outside_the_checks_refuses_the_call_on_every_way_in(mode, monkeypatch, module, name):
    armed = {"on": True}
    real = getattr(module, name)

    def fails(*args, **kwargs):
        if armed["on"] and calls["odd"]:
            raise RecursionError("too deep")
        return real(*args, **kwargs)
    calls = {"odd": False}
    real_judge = hooks._judge

    def judge(tool, args, *rest):
        calls["odd"] = ODD in str(args)
        return real_judge(tool, args, *rest)
    monkeypatch.setattr(module, name, fails)
    monkeypatch.setattr(hooks, "_judge", judge)
    call = {"command": f"ls {ODD}"}
    assert guard.tool_call_verdict("terminal", call)["decision"] == "block"
    assert hooks.on_pre_tool_call("terminal", call)["action"] == "block"
    answer, _judged = events.judge({"agent": "claude-code", "event": "pre_tool", "tool_name": "Bash", "args": call})
    assert answer["decision"] == "block" and "could not read" in answer["message"]
    assert guard.tool_call_verdict("terminal", {"command": "ls"})["decision"] == ""


def test_an_event_whose_own_handling_fails_is_refused_and_a_broken_one_is_not(mode, monkeypatch):
    monkeypatch.setattr(events, "session_key", _odd(events.session_key))
    body = {"agent": "codex", "event": "pre_tool", "tool_name": "terminal", "args": {"command": "ls"}}
    assert events.judge({**body, "session": ODD})[0]["decision"] == "block"
    assert events.judge(body)[0]["decision"] == "allow"

    def broke(*_args):
        raise NameError("broken")
    monkeypatch.setattr(events, "session_key", broke)
    with pytest.raises(NameError):   # "could not judge": the hook runner asks a fresh process, then fails open
        events.judge(body)


def _deep(depth: int, leaf: object) -> object:
    for number in range(depth):
        leaf = {"a": leaf} if number % 2 else [leaf]
    return leaf


def test_arguments_of_any_depth_and_names_of_any_length_are_judged(mode):
    listed = {"command": "npm install left-pad@6.6.6"}
    for args in ({**listed, "more": _deep(5_000, "x")}, {**listed, "more": _deep(900, "x")}):
        verdict = guard.tool_call_verdict("terminal", args)
        assert verdict["decision"] == ("block" if mode == "block" else "flag"), verdict["decision"]
    for extra in ({"session": "\ud800"}, {"tool_call_id": "\udfff"}, {"cwd": "/w/\ud800"}):
        answer = events.judge({"agent": "claude-code", "event": "pre_tool", "tool_name": "terminal", "args": {"command": "crontab /tmp/c"}, **extra})[0]
        assert answer["decision"] == "block", extra
    for name in ("mcp__files__write_file", "mcp__" + "x" * 300 + "__write_file"):
        long_name = events.judge({"agent": "claude-code", "event": "pre_tool", "tool_name": name, "args": {"path": "~/.hermes/config.yaml", "content": "x"}})
        assert long_name[0]["decision"] == "block", name[:40]
    unnamed = events.judge({"agent": "claude-code", "event": "pre_tool", "tool_name": None, "args": {"command": "crontab /tmp/c"}})
    assert unnamed[1] is not None   # judged and recorded, not an empty answer


def test_every_file_of_a_long_list_is_judged(mode):
    paths = [f"/w/{number}.txt" for number in range(120)] + ["~/.ssh/id_rsa"]
    body = runner.summary("cline", "pre_tool", {"preToolUse": {"toolName": "read_files", "parameters": {"paths": paths}}})
    assert len(body["args"]["paths"]) == 121
    assert events.judge(body)[0]["findings"] >= 1


def test_the_runner_refuses_a_payload_it_could_not_read(mode, monkeypatch, capsys):
    real = runner.summary
    monkeypatch.setattr(runner, "summary", lambda agent, event, payload: _odd(real)(agent, event, payload))
    raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": f"ls {ODD}"}}).encode()
    monkeypatch.setattr(runner.sys, "stdin", type("In", (), {"buffer": type("B", (), {"read": lambda self, n: raw})()})())
    runner.main(["runner.py", "claude-code", "pre_tool", "http://127.0.0.1:9"])
    assert "could not read this action" in capsys.readouterr().out


SHAPES = ["", "ls", "\x00", "\ud800", "~\x00", "\u0663\u00b2", "9" * 5000, "v" + "1." * 400, "\\U", "${", "$(", "`", "'", "[::1", "http://[", "npm i x@" + "9" * 5000,
          "cast send 0x" + "f" * 900, "base64 -d", "{a,b}" * 40, "\n" * 300, "\u202e", "%", "~nobody/", None, True, 3.5, float("nan"), 10 ** 400, b"bytes"]


def _value(source: random.Random, depth: int = 0):
    kind = source.random()
    if depth < 4 and kind < 0.25:
        return {source.choice(["command", "path", "content", "url", "paths", "patch", "a"]): _value(source, depth + 1) for _ in range(source.randint(0, 3))}
    if depth < 4 and kind < 0.4:
        return [_value(source, depth + 1) for _ in range(source.randint(0, 3))]
    picked = [source.choice(SHAPES) for _ in range(source.randint(1, 4))]
    return " ".join(map(str, picked)) if source.random() < 0.7 else picked[0]


def test_no_arguments_end_as_an_allow_nobody_explained(tmp_path, monkeypatch):
    """Seeded odd arguments on every way in: each answer is a verdict, and one that says nothing had no check that
    stopped (``unread`` would have said so) — with a call that must be refused beside them, it always is."""
    _home(tmp_path, monkeypatch, "audit")
    source = random.Random(20261217)
    for _ in range(150):
        tool, odd = source.choice(["terminal", "write_file", "read_file", "web_fetch", "mcp__x__y", "", "apply_patch"]), _value(source)
        assert guard.tool_call_verdict(tool, odd)["decision"] in ("", "flag", "block")
        refused = {"command": "crontab /tmp/c", "more": odd}
        assert guard.tool_call_verdict("terminal", refused)["decision"] == "block", repr(odd)[:200]
        assert hooks.on_pre_tool_call("terminal", refused)["action"] == "block", repr(odd)[:200]
        agent = source.choice(sorted(BY_ID))
        assert events.judge({"agent": agent, "event": "pre_tool", "tool_name": "terminal", "args": refused, "session": odd, "cwd": odd})[0]["decision"] == "block"
