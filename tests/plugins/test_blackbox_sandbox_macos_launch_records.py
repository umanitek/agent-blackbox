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
#: The digest tests need no Seatbelt, but the macOS launcher's digest step and its profile layout (``<agent>.sb``):
#: on Linux the sync writes ``<agent>.policy`` and runs another launcher (BB-115).
MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the macOS launcher's digest step and profile layout are macOS's")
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


def _launcher_digest(path) -> str:
    """The digest the launcher records for the profile at *path* (its own digest step, run as the launcher runs it)."""
    script = f'p="$1"; d="${{p%/profiles/*}}"; [ "$d" = "$p" ] && d="${{p%/*}}"\n{launchers.digest_script()}printf "%s" "$g"'
    done = subprocess.run(["/bin/sh", "-c", script, "digest", str(path)], capture_output=True, text=True, timeout=60, check=True)
    return done.stdout


@pytest.fixture
def signed(tmp_path, monkeypatch):
    """Blackbox's own profiles as ``render_signed`` writes them, for claude-code and the shared policy."""
    from plugins.blackbox.kernel import config as config_mod
    from plugins.blackbox.shields.files import mode as files_mode, sandbox
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    monkeypatch.setattr(config_mod, "_blackbox_entry", dict)
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    return sandbox


@MAC
def test_the_launchers_digest_is_the_one_verified_digest_recomputes_for_every_profile_form(signed):
    """DEC-PENDING-de4b5b / L2 drift guard: one formula, render_signed's. The launcher works the agent out of the path
    the way digests_for names it: the agent's own file, its allow-once and per-run copies, its project profiles, and
    the shared policy (no agent)."""
    from plugins.blackbox.shields.files.sandbox import profiles
    own = signed.layout.agent_profile("claude-code")
    text = own.read_text(encoding="utf-8")
    project = profiles.projects_dir("claude-code") / "0123456789abcdef.sb"
    project.parent.mkdir(parents=True, exist_ok=True)
    forms = {own: "claude-code", signed.layout.profile_path(): "", project: "claude-code",
             own.with_name("claude-code.once.sb"): "claude-code", own.with_name("claude-code.run.4242.sb"): "claude-code"}
    for path in (project, own.with_name("claude-code.once.sb"), own.with_name("claude-code.run.4242.sb")):
        path.write_text(text, encoding="utf-8")
    for path, agent in forms.items():
        expected = profiles.verified_digest(str(path), agent)
        assert expected and _launcher_digest(path) == expected, path


@MAC
def test_a_profile_changed_after_blackbox_wrote_it_records_a_digest_no_profile_has(signed):
    """L2: the record is computed from the text the launch runs, never read from the marker line it carries."""
    from plugins.blackbox.shields.files.sandbox import profiles
    own = signed.layout.agent_profile("claude-code")
    marker = profiles.digest_of(str(own))
    own.write_text(own.read_text(encoding="utf-8") + "(allow default)\n", encoding="utf-8")
    assert profiles.digest_of(str(own)) == marker, "the control: the copied marker still reads as Blackbox's"
    assert _launcher_digest(own) not in {marker, ""}
