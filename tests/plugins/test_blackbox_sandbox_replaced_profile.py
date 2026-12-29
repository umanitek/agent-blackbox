"""An agent started before its sandbox profile was rewritten is still inside Blackbox's sandbox (BB-399).

Blackbox rewrites an agent's profile whenever what it holds changes: a setting, or a folder the agent makes at its first run.
The session-start check knew only the profiles on disk, so an agent started seconds before a rewrite was called outside the
sandbox: a HIGH record, and in Block mode every one of its calls refused.

Contracts:
* a launch on a profile Blackbox replaced since is SANDBOXED when it began before the replacement, never when it began after;
* the replaced profile counts for its own agent only, and only a text Blackbox rendered is remembered.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import layout, platform, profiles, session_check
from tests.waiting import wait_until

AGENT = "claude-code"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    state = {"mode": "block", "shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": [AGENT, "codex"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    session_check.reset()
    yield state
    session_check.reset()


def _render(*protected: str) -> str:
    """Writes the profiles for File Shield protecting *protected*; the digest of the agent's own."""
    sandbox.sync(files_mode.build(enabled=True, protected=protected, sandboxed=(AGENT, "codex")))
    return profiles.digest_of(str(layout.agent_profile(AGENT)))


@pytest.fixture
def launch():
    """``launch()``: a program started as the agent by Blackbox's real launcher, now in its sandbox."""
    from plugins.blackbox.shields.files.sandbox.platform.macos import launchers
    started: list[subprocess.Popen] = []

    def start() -> int:
        import psutil
        started.append(subprocess.Popen(["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher",
                                         str(layout.agent_profile(AGENT)), "/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        pid = started[-1].pid
        wait_until(lambda: psutil.Process(pid).name() == "cat", timeout=30, what="the agent in its sandbox")
        return pid
    yield start
    for each in started:
        each.kill()
        each.wait(timeout=30)


@REAL
def test_a_session_of_an_agent_started_before_the_rewrite_is_not_refused(launch, tmp_path):
    before = _render()
    pid = launch()
    assert session_check.check(AGENT, "s-0", pid) is platform.SandboxCheck.SANDBOXED, "the control"
    assert _render(str(tmp_path / "Taxes")) != before
    assert session_check.check(AGENT, "s-1", pid) is platform.SandboxCheck.SANDBOXED
    assert session_check.refusal(AGENT, "s-1") is None and session_check.records() == []
    _render()   # and back again
    assert session_check.check(AGENT, "s-2", pid) is platform.SandboxCheck.SANDBOXED


@REAL
def test_a_launch_after_the_rewrite_on_the_replaced_profile_is_not_blackboxs(launch, tmp_path):
    _render()
    pid = launch()
    _render(str(tmp_path / "Taxes"))
    [record] = layout.started_dir().iterdir()
    later = time.time() + 60
    os.utime(record, (later, later))
    assert session_check.check(AGENT, "s-1", pid) is platform.SandboxCheck.NOT_SANDBOXED


def test_a_replaced_profile_is_remembered_for_its_own_agent_with_when(tmp_path):
    before = _render()
    began = time.time()
    now = _render(str(tmp_path / "Taxes"))
    known = profiles.known_digests(AGENT)
    assert began - 1 <= known[before] <= time.time() and known[now] == float("inf")
    assert before not in profiles.known_digests("codex")
    assert before not in profiles.digests_for(AGENT), "what is on disk now stays apart"


def test_a_profile_blackbox_did_not_render_is_not_remembered(tmp_path):
    digest = _render()
    own = layout.agent_profile(AGENT)
    own.write_text(own.read_text(encoding="utf-8") + "(allow file-read*)\n", encoding="utf-8")   # the marker stays, the text does not
    _render(str(tmp_path / "Taxes"))
    assert digest not in profiles.known_digests(AGENT)


def test_what_is_remembered_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(profiles, "MAX_REPLACED", 4)
    seen = [_render(str(tmp_path / str(n))) for n in range(6)]
    known = profiles.known_digests(AGENT)
    assert seen[-1] in known and seen[-2] in known and seen[0] not in known
