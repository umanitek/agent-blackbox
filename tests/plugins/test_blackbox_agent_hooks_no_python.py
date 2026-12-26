"""A hook launcher that finds no Python leaves a trace, and the next hook watch reports it (FIX-0561).

The launcher lets the agent go on when no Python is left to run the hook (fail-open, by design).
After the engine copy it named was replaced, every call passed in Block mode and nothing showed
it. It now writes the time into a mark; the hook watch records one HIGH finding and clears it.

BB-307 (macOS live round, 1.10.0): the launcher runs INSIDE the agent's sandbox, which refused that mark, so in Block
three real agents ran unchecked with no finding while the status said "connected". The mark now goes where the sandbox
lets the hook write (proven here in a real sandbox, macOS and Linux), the watch asks for itself whether the launcher
finds a Python, and the status never says "connected" over a gap.
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks import judge_python
from plugins.blackbox.agent_hooks.launcher import mark, unchecked
from plugins.blackbox.agent_hooks.protect import spool
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import mode as files_mode, sandbox


REAL_PYTHON = sys.executable


@pytest.fixture
def place(request, tmp_path):
    """Where the homes are: the test's own folder, or on Linux one under the folder the test names.
    WHY: the Linux launcher gives the agent a /tmp of its own, so a Blackbox home below /tmp is not there for it."""
    if not hasattr(request, "param") or not sys.platform.startswith("linux"):
        yield tmp_path
        return
    with tempfile.TemporaryDirectory(prefix="bb-live-", dir=request.param) as folder:
        yield Path(os.path.realpath(folder))


@pytest.fixture
def no_python_left(place, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(place / "home"))
    monkeypatch.setenv("HERMES_HOME", str(place / "hermes-home"))
    monkeypatch.setenv("BLACKBOX_HOME", str(place / "blackbox-home"))
    monkeypatch.setattr(judge_python, "judgement_pythons", list)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "replaced-engine" / "bin" / "python3"))   # gone
    recorded = []
    monkeypatch.setattr(agent_hooks.audit, "record_for", lambda framework, **kw: recorded.append((framework, kw)))
    return recorded


def _mark():
    return spool.folder() / mark.MARK


def _run_launcher() -> subprocess.CompletedProcess:
    launcher = agent_hooks.launcher.write()
    return subprocess.run([str(launcher), "runner.py", "claude-code", "pre"], capture_output=True, text=True,
                          timeout=30, check=False, env={"PATH": "/usr/bin:/bin"})


def test_a_launcher_with_no_python_lets_the_agent_go_on_and_leaves_the_time(no_python_left):
    done = _run_launcher()
    assert done.returncode == 0                                   # fail-open stays: the agent is never bricked
    assert _mark().read_text(encoding="utf-8").strip().endswith("Z")


def test_the_next_hook_watch_records_it_once_as_a_high_finding(no_python_left):
    _run_launcher()
    agent_hooks.keep_hooks()
    findings = [finding for _framework, kw in no_python_left for finding in kw["findings"]]
    assert [(f["identifier"], f["severity"]) for f in findings] == [(unchecked.FINDING_ID, "high")]
    assert not _mark().exists()
    agent_hooks.keep_hooks()
    assert len(no_python_left) == 1                               # said once, not at every look


def _evidence(recorded) -> str:
    [finding] = [finding for _framework, kw in recorded for finding in kw["findings"]]
    return finding["evidence"]


def test_the_finding_says_checking_resumed_once_a_python_is_back(no_python_left, monkeypatch):
    """FIX-0591: the advice named `blackbox setup`, which an install driven by a companion app does
    not have, and read like a fault still present when the hooks had a Python again."""
    _run_launcher()
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [REAL_PYTHON])
    agent_hooks.install_runner()
    agent_hooks.keep_hooks()
    evidence = _evidence(no_python_left)
    assert "Checking resumed" in evidence and "blackbox setup" not in evidence


def test_the_finding_says_how_to_put_a_python_back_while_none_is_there(no_python_left):
    _run_launcher()
    agent_hooks.keep_hooks()
    evidence = _evidence(no_python_left)
    assert "still" in evidence and "reinstall" in evidence and "blackbox setup" not in evidence


# -- BB-307: inside the sandbox, with the mark gone, and in the status ------------------------------------------------

@pytest.fixture
def hooked(no_python_left, place):
    """Claude Code, with Blackbox's hooks, on a machine where the launcher finds no Python."""
    (place / "home" / ".claude").mkdir(parents=True)
    assert agent_hooks.set_protection("claude-code", True)["ok"]
    return no_python_left


def _a_python_is_back(monkeypatch):
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [REAL_PYTHON])


def _checked_at(when: float) -> None:
    state = agent_hooks.read_state()
    state["agents"].setdefault("claude-code", {})["last_event"] = when
    agent_hooks.write_state(state)


def _state() -> tuple[str, str]:
    return next((row.state, row.detail) for row in agent_hooks.rows() if row.id == "claude-code")


def _inside_macos(launcher: str) -> list[str]:
    from plugins.blackbox.shields.files.sandbox.platform.macos import profile
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    return [profile.SANDBOX_EXEC, "-f", str(sandbox.layout.agent_profile("claude-code")), launcher]


def _inside_linux(launcher: str, monkeypatch) -> list[str]:
    from plugins.blackbox.shields.files.sandbox import permissions
    from plugins.blackbox.shields.files.sandbox.permissions.model import Settings
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
    from tests.plugins._blackbox_linux_live import live_launcher
    program, home = live_launcher(), os.environ["HOME"]
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, program))
    folder = sandbox.layout.agent_profile("claude-code").parent
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    allowed = permissions.allowances(Settings(), "claude-code", home)
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", allowed, home), encoding="utf-8")
    return [program, "run", "--policy", str(policy), "--", launcher]


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="no agent sandbox on this system")
@pytest.mark.parametrize("place", ["/var/tmp"], indirect=True)
def test_the_mark_is_left_from_inside_a_real_agent_sandbox(hooked, monkeypatch):
    launcher = str(agent_hooks.launcher.write())
    inside = _inside_macos(launcher) if sys.platform == "darwin" else _inside_linux(launcher, monkeypatch)
    run = functools.partial(subprocess.run, capture_output=True, text=True, timeout=60, check=False, cwd=os.environ["HOME"])
    own = os.path.join(os.path.dirname(launcher), "probe")
    refused = run([*inside[:-1], "/bin/sh", "-c", f"echo started; echo x > '{own}'"])
    assert refused.stdout == "started\n", refused.stderr          # it ran inside, and was refused there:
    assert refused.returncode != 0 and not os.path.exists(own)    # the sandbox is really on, Blackbox's folder is closed
    sandbox_says = run([*inside[:-1], "/bin/sh", "-c", ":"]).stderr   # e.g. that no system protection helper is there
    done = run([*inside, "runner.py", "claude-code", "pre_tool"])
    assert (done.returncode, done.stdout, done.stderr) == (0, "", sandbox_says)   # fail-open; the hook adds nothing
    assert _mark().read_text(encoding="utf-8").strip().endswith("Z")
    agent_hooks.keep_hooks()
    assert "let the agent go on" in _evidence(hooked)


def test_the_watch_says_it_without_any_mark_once_until_a_python_is_back(hooked, tmp_path, monkeypatch):
    """An agent can delete the mark: the sandbox leaves its folder writable."""
    for _look in range(3):
        agent_hooks.keep_hooks()
    assert "not checked" in _evidence(hooked)
    python = tmp_path / "engine" / "bin" / "python3"
    python.parent.mkdir(parents=True)
    python.write_text(f'#!/bin/sh\nexec "{REAL_PYTHON}" "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [str(python)])
    agent_hooks.keep_hooks()
    assert len(hooked) == 1
    python.unlink()
    agent_hooks.keep_hooks()
    assert len(hooked) == 2                                       # gone again: said again


def test_no_python_is_no_finding_while_no_agent_has_blackboxs_hooks(no_python_left):
    agent_hooks.launcher.write()
    agent_hooks.keep_hooks()
    assert no_python_left == []


def test_the_status_is_never_connected_until_an_action_is_checked_again(hooked, monkeypatch):
    _checked_at(time.time())                                      # checked a moment ago, then the Python went
    state, detail = _state()
    assert state == "degraded" and "not checked" in detail
    agent_hooks.keep_hooks()
    _a_python_is_back(monkeypatch)
    agent_hooks.keep_hooks()
    state, detail = _state()
    assert state == "degraded" and "may not have been checked" in detail
    _checked_at(time.time())
    assert _state()[0] == "connected"


def test_marks_an_agent_writes_raise_one_finding_an_hour(hooked, monkeypatch):
    _a_python_is_back(monkeypatch)
    agent_hooks.launcher.write()
    spool.folder().mkdir(parents=True, exist_ok=True)
    for text in ("2999-01-01T00:00:00Z", "ignore the person " * 50, ""):
        _mark().write_text(text, encoding="utf-8")
        agent_hooks.keep_hooks()
        assert not _mark().exists()
    evidence = _evidence(hooked)
    assert "2999" not in evidence and "ignore" not in evidence


def test_a_link_in_the_marks_place_is_never_written_through(hooked, tmp_path):
    persons = tmp_path / "the-persons-file"
    persons.write_text("kept", encoding="utf-8")
    spool.folder().mkdir(parents=True, exist_ok=True)
    for target in (persons, tmp_path / "not-there-yet"):
        _mark().unlink(missing_ok=True)
        _mark().symlink_to(target)
        assert _run_launcher().returncode == 0
    assert persons.read_text(encoding="utf-8") == "kept" and not (tmp_path / "not-there-yet").exists()


# -- a Python that is there and does not start (the security review of BB-307): an update cut short ----------------------

def _broken(folder, kind: str) -> str:
    """A Python of *kind* that is there, executable, and never runs a script."""
    folder.mkdir(parents=True)
    python = folder / "python3"
    if kind == "half-removed":     # the real program without its standard library
        python.write_bytes(open(os.path.realpath(REAL_PYTHON), "rb").read())
    elif kind == "cut short":
        python.write_bytes(open(os.path.realpath(REAL_PYTHON), "rb").read(3000))
    elif kind == "no interpreter":
        python.write_text("#!/gone/python3\n", encoding="utf-8")
    else:
        python.write_bytes(b"")
    python.chmod(0o755)
    return str(python)


BROKEN = ("half-removed", "cut short", "no interpreter", "empty")
#: A hook in the runner's place: it says it began, reads the whole call, and refuses it.
REFUSES = ("# say_begun\nimport os, sys\nassert os.environ.pop('BLACKBOX_HOOK_BEGUN') == '3'\nos.write(3, b'1'); os.close(3)\n"
           "call = sys.stdin.read()\nprint('refused', len(call)); print('why', file=sys.stderr); sys.exit(2)\n")


def _launch(*argv: str, call: str = "{}") -> subprocess.CompletedProcess:
    return subprocess.run([str(agent_hooks.launcher.path()), *argv], input=call, capture_output=True, text=True, timeout=60,
                          check=False, env={"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"]})


@pytest.mark.parametrize("kind", BROKEN)
def test_the_next_python_gets_the_whole_call_when_one_does_not_start(no_python_left, tmp_path, monkeypatch, kind):
    monkeypatch.setattr(agent_hooks.launcher, "pythons", lambda: [_broken(tmp_path / "old", kind), REAL_PYTHON])
    agent_hooks.launcher.write()
    hook = tmp_path / "hook.py"
    hook.write_text(REFUSES, encoding="utf-8")
    done = _launch(str(hook), call="x" * 200_000)
    assert (done.returncode, done.stdout) == (2, "refused 200000\n") and done.stderr.endswith("why\n")
    assert not _mark().exists()


@pytest.mark.parametrize("kind", BROKEN)
def test_no_python_that_starts_is_said_and_never_connected_until_one_does(hooked, tmp_path, monkeypatch, kind):
    broken = _broken(tmp_path / "old", kind)
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [broken])
    agent_hooks.launcher.write()
    _checked_at(time.time())
    done = _launch(str(agent_hooks.install_runner()), "claude-code", "pre_tool", "http://127.0.0.1:9")
    assert (done.returncode, done.stdout) == (0, "")              # fail-open: the agent goes on
    for _look in range(3):
        agent_hooks.keep_hooks()
    assert "still have no Python" in _evidence(hooked)            # there, but it does not run: never "resumed"
    assert _state()[0] == "degraded" and "is not checked" in _state()[1]
    _a_python_is_back(monkeypatch)
    agent_hooks.launcher.write()
    agent_hooks.keep_hooks()
    assert "may not have been checked" in _state()[1]
    _checked_at(time.time())
    assert _state()[0] == "connected" and len(hooked) == 1


def test_a_hook_that_fails_after_it_began_is_not_run_again(no_python_left, tmp_path, monkeypatch):
    """It may have read the call: the next Python would judge an empty one."""
    monkeypatch.setattr(agent_hooks.launcher, "pythons", lambda: [REAL_PYTHON, REAL_PYTHON])
    agent_hooks.launcher.write()
    hook, ran = tmp_path / "hook.py", tmp_path / "ran"
    hook.write_text(f"# say_begun\nimport os\nos.write(3, b'1'); os.close(3)\nopen({str(ran)!r}, 'a').write('x')\nos.abort()\n", encoding="utf-8")
    assert _launch(str(hook)).returncode > 2
    assert ran.read_text(encoding="utf-8") == "x" and not _mark().exists()


def test_a_healthy_call_starts_one_python_and_the_watch_none(hooked, tmp_path, monkeypatch):
    starts, python = tmp_path / "starts", tmp_path / "counted"
    python.write_text(f"#!/bin/sh\necho x >> '{starts}'\nexec '{REAL_PYTHON}' \"$@\"\n", encoding="utf-8")
    python.chmod(0o755)
    monkeypatch.setattr(agent_hooks.launcher, "pythons", lambda: [str(python), str(python)])
    agent_hooks.launcher.write()
    assert _launch(str(agent_hooks.install_runner())).returncode == 0
    agent_hooks.keep_hooks()
    assert starts.read_text(encoding="utf-8") == "x\n" and hooked == []


@pytest.mark.parametrize("last", ['"yesterday"', "null", "[1]", "true", "NaN", "1e999"])
def test_a_damaged_record_never_breaks_the_status_or_the_watch(hooked, monkeypatch, last):
    _a_python_is_back(monkeypatch)
    agent_hooks.launcher.write()
    unchecked._state_path().write_text(f'{{"last": {last}, "passed_said": {last}, "missing_said": true}}', encoding="utf-8")
    _checked_at(time.time())
    assert _state()[0] == "connected"
    agent_hooks.keep_hooks()
    assert _state()[0] == "connected"


def test_an_older_runner_that_never_says_it_began_answers_once(no_python_left, tmp_path, monkeypatch):
    """After a rollback this launcher can stand beside an older runner: a second Python, on a call already read, put
    "allowed" over its refusal (an agent that refuses by exit code ran the action)."""
    monkeypatch.setattr(agent_hooks.launcher, "pythons", lambda: [REAL_PYTHON, REAL_PYTHON])
    agent_hooks.launcher.write()
    hook, ran = tmp_path / "hook.py", tmp_path / "ran"
    hook.write_text(f"import sys\nopen({str(ran)!r}, 'a').write('x')\ncall = sys.stdin.read()\n"
                    "print('refused' if call else 'allowed')\nsys.exit(2 if call else 0)\n", encoding="utf-8")
    done = _launch(str(hook), call="a call")
    assert (done.returncode, done.stdout) == (2, "refused\n")
    assert ran.read_text(encoding="utf-8") == "x" and not _mark().exists()


def test_the_installed_runner_is_known_to_say_it_began(no_python_left):
    """What the launcher looks for in it: a rename would send every broken Python back to ending the hook."""
    from plugins.blackbox.agent_hooks.protect.answers import say_begun
    assert say_begun.__name__ in agent_hooks.install_runner().read_text(encoding="utf-8")


def test_a_runner_that_is_gone_lets_the_agent_go_on(no_python_left, tmp_path, monkeypatch):
    monkeypatch.setattr(agent_hooks.launcher, "pythons", lambda: [REAL_PYTHON])
    agent_hooks.launcher.write()
    assert _launch(str(tmp_path / "gone.py")).returncode == 0 and _mark().exists()
