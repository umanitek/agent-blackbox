"""macOS launch records are pruned and a launch that can not be recorded says so (BB-059, LOOP-001
cycle 29). The launcher records ``<sandbox>/started/<nonce>`` (its agent's pid) and the root helper
reports a sandbox refusal only when its tag names a recorded launch (DEC-171). Old records used to stay
forever, so a dead launch's nonce, written in the log every program of the person's can read, kept
vouching for refusals. Each start now removes the records past the grace whose agent is gone.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
PAST_GRACE = (launchers.STARTED_GRACE_MINUTES + 5) * 60


def _profile(tmp_path):
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    return profile


def _launch(profile):
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(profile), "/usr/bin/true"]
    return subprocess.run(launch, capture_output=True, text=True, timeout=60, check=False)


def _gone_pid() -> int:
    child = subprocess.Popen(["/usr/bin/true"])
    child.wait()
    return child.pid


def _record(folder, name, pid, age_seconds):
    path = folder / name
    path.write_text(f"{pid}\n", encoding="utf-8")
    then = time.time() - age_seconds
    os.utime(path, (then, then))
    return path


@REAL
def test_a_start_removes_old_records_of_gone_agents_and_keeps_the_rest(tmp_path):
    profile = _profile(tmp_path)
    started = tmp_path / "sandbox" / launchers.STARTED_FOLDER
    started.mkdir(mode=0o700)
    gone = _gone_pid()
    old_gone = _record(started, "00000000000000aa", gone, PAST_GRACE)
    old_garbage = _record(started, "00000000000000bb", "not-a-pid", PAST_GRACE)
    old_alive = _record(started, "00000000000000cc", os.getpid(), PAST_GRACE)
    fresh_gone = _record(started, "00000000000000dd", gone, 60)
    done = _launch(profile)
    assert done.returncode == 0, done.stderr
    assert not old_gone.exists(), "a dead launch past the grace no longer vouches for a refusal"
    assert not old_garbage.exists(), "a record that names no pid is not a launch"
    assert old_alive.exists(), "an agent still running keeps its record"
    assert fresh_gone.exists(), "a program the agent left running keeps the nonce within the grace"
    assert len(list(started.iterdir())) == 3, "the two kept and this launch's own record"
    assert launchers.STARTED_UNRECORDED not in done.stderr


@REAL
def test_a_launch_that_can_not_be_recorded_still_starts_and_says_so(tmp_path):
    profile = _profile(tmp_path)
    (tmp_path / "sandbox" / launchers.STARTED_FOLDER).write_text("a file where the folder goes", encoding="utf-8")
    done = _launch(profile)
    assert done.returncode == 0, "fail-open: the agent starts"
    assert f"blackbox: {launchers.STARTED_UNRECORDED}" in done.stderr
