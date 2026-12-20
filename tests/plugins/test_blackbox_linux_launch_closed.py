"""A Linux agent the person sandboxes never starts without its sandbox.

The launcher's own part is proven on a real kernel (``helper/tests/sandbox_linux.rs``). Here: a launcher
script whose policy is missing starts nothing, unless the person stopped Blackbox; a probe that could not
answer takes no launcher off PATH, also right after an update; and a kernel too old to keep a file closed
makes the sandbox unavailable, said as such, instead of refusing every agent.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from plugins.blackbox.shields.files.sandbox.platform import posix_scripts
from plugins.blackbox.shields.files.sandbox.platform.linux import launchers, probe

GOOD = {"format": 1, "userns": True, "why": "", "short": False, "fresh_proc": True, "signals": "landlock-scope"}


@pytest.fixture
def launcher(tmp_path, monkeypatch):
    """A stand-in ``blackbox-sandbox`` whose probe answers what the test sets."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    program, answer = tmp_path / "blackbox-sandbox", tmp_path / "answer"
    program.write_text(f"#!/bin/sh\ncat {answer} 2>/dev/null || exit 1\n", encoding="utf-8")
    program.chmod(0o755)
    monkeypatch.setattr(probe, "_cache", {})

    def says(value: object) -> None:
        probe._cache.clear()   # a new process: nothing in memory
        answer.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return str(program), says


@pytest.mark.parametrize("now", ["", "not json", {**GOOD, "userns": False, "short": True, "fresh_proc": None, "signals": "none"}],
                         ids=["no-answer", "half-an-answer", "ran-short"])
def test_a_machine_that_is_short_for_a_moment_still_counts_as_able(launcher, now):
    program, says = launcher
    says(GOOD)
    assert probe.unavailable(program) is None
    says(now)
    assert probe.unavailable(program) is None, "the launchers would be taken off PATH"


def test_a_machine_that_really_changed_is_believed(launcher):
    program, says = launcher
    says(GOOD)
    assert probe.unavailable(program) is None
    says({**GOOD, "userns": False, "why": "this machine does not allow unprivileged user namespaces", "fresh_proc": None})
    assert "does not allow" in str(probe.unavailable(program))


def test_without_an_earlier_good_answer_nothing_is_claimed(launcher):
    program, says = launcher
    says("")
    assert probe.unavailable(program)


def test_right_after_an_update_the_last_answer_of_this_kernel_stands(launcher, tmp_path, monkeypatch):
    program, says = launcher
    says(GOOD)
    assert probe.unavailable(program) is None
    (tmp_path / "blackbox-sandbox").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")   # an update, not yet answering
    probe._cache.clear()
    assert probe.unavailable(program) is None
    probe._cache.clear()
    monkeypatch.setattr(probe.os, "uname", lambda: type("Uname", (), {"release": "another-kernel"}))
    assert probe.unavailable(program), "another kernel's answer says nothing about this one"


def test_a_kernel_too_old_to_keep_a_file_closed_makes_the_sandbox_unavailable(launcher):
    program, says = launcher
    says({**GOOD, "keeps_covers": False})
    assert "older than 5.8" in str(probe.unavailable(program))
    says(GOOD)   # an older launcher does not answer it
    assert probe.unavailable(program) is None


@pytest.mark.parametrize("kind", ["shell", "code", "agent"])
def test_with_blackbox_stopped_by_the_person_a_missing_policy_refuses_nothing(tmp_path, monkeypatch, kind):
    mark = tmp_path / "stopped"
    mark.write_text("", encoding="utf-8")
    monkeypatch.setattr(posix_scripts.protection_stop, "mark_path", lambda: mark)
    done = _start(*_launch(tmp_path, monkeypatch, kind, installed=True))
    assert done.returncode == 0 and "AGENT-RAN" in done.stdout, done


def _start(script: str, tmp_path, *words: str) -> subprocess.CompletedProcess:
    path = tmp_path / "launch"
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return subprocess.run([str(path), *words], capture_output=True, text=True, check=False, cwd=tmp_path,
                          env={"PATH": f"{tmp_path / 'real'}:/usr/bin:/bin"})


@pytest.mark.parametrize("kind", ["agent", "shell", "code"])
@pytest.mark.parametrize("installed", [True, False], ids=["sandbox-installed", "no-helper"])
def test_a_missing_policy_starts_nothing_where_the_sandbox_is_installed(tmp_path, monkeypatch, kind, installed):
    done = _start(*_launch(tmp_path, monkeypatch, kind, installed))

    if installed:
        assert done.returncode == 126 and "AGENT-RAN" not in done.stdout and "was not started" in done.stderr, done
    else:   # no helper, no sandbox on this machine: the hooks, as before
        assert done.returncode == 0 and "AGENT-RAN" in done.stdout, done


def _launch(tmp_path, monkeypatch, kind: str, installed: bool) -> tuple:
    """A launcher of *kind* whose policy is missing: what :func:`_start` takes."""
    monkeypatch.setattr(launchers, "READY", "true" if installed else "false")
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "codex").write_text("#!/bin/sh\necho AGENT-RAN\n", encoding="utf-8")
    (tmp_path / "real" / "codex").chmod(0o755)
    missing, canary = str(tmp_path / "codex.policy"), str(tmp_path / "canary")
    script, words = {
        "agent": (launchers.launcher_script("codex", str(tmp_path / "bin"), missing, canary), ()),
        "shell": (launchers.shell_shim("bash", str(tmp_path / "bin"), missing, canary), ("-c", "echo AGENT-RAN")),
        "code": (launchers.command_shim(missing, canary), ("/bin/echo", "AGENT-RAN")),
    }[kind]
    return (script, tmp_path, *words)
