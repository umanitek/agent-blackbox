"""Whether a process is really inside a sandbox, asked of macOS itself (the 1.9.1 review's session-start check: the hook
asks the system, so an agent started round Blackbox's launcher — an alias, a function, ZDOTDIR, PATH — is seen).

Contract: ``platform.process_is_sandboxed(pid, reference_pid=None, *, digests=, started=) -> SandboxCheck`` (exported
from the sandbox platform facade; the signature the Linux half shares; macOS ignores *reference_pid*). *digests*: the
profile digests Blackbox rendered for the agent (none: COULD_NOT_TELL); *started*: the start time the caller saw
(``psutil`` ``create_time``), which pins the pid (the re-review, J7). Only an exact answer counts: an error from
``sandbox_check`` is COULD_NOT_TELL, never sandboxed.
SANDBOXED only for a process under a profile Blackbox's launcher started (its launch's own probe name refused, the
control name allowed: the re-review, High), NOT_SANDBOXED for any other process, under another Seatbelt profile too
(Codex's own, a deny-by-default one, Blackbox's profile file run without the launcher), and COULD_NOT_TELL whenever
the answer can not be trusted: a pid of 0 or below, a process that is not there before or after the question (``sandbox_check``
answers 1, "sandboxed", for a pid nobody holds, and 0 for pid 0, measured on macOS 27.2.1). A caller treats
COULD_NOT_TELL as not proven sandboxed (LES-159).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
pytestmark = REAL
OPEN_PROFILE = "(version 1)\n(allow default)\n"


def _start(pid: int) -> float:
    import psutil
    return psutil.Process(pid).create_time()


def _digests() -> set[str]:
    from plugins.blackbox.shields.files.sandbox import profiles
    return {profiles.digest_of(str(sandbox.layout.agent_profile("claude-code")))}


def _check(pid: int, digests=None, started=None):
    return platform.process_is_sandboxed(pid, digests=_digests() if digests is None else digests,
                                         started=_start(pid) if started is None else started)


def _running_cat(pid: int) -> bool:
    """True once *pid* is /bin/cat: sandbox-exec has applied its profile and run it (asking earlier races the start)."""
    import psutil
    try:
        return psutil.Process(pid).exe() == "/bin/cat"
    except (psutil.Error, OSError):
        return False


@pytest.fixture
def children(tmp_path):
    """A plain child and one under Seatbelt, both waiting on their stdin; stopped at the end."""
    profile = tmp_path / "open.sb"
    profile.write_text(OPEN_PROFILE, encoding="utf-8")
    started = [subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
               for command in (["/bin/cat"], ["/usr/bin/sandbox-exec", "-f", str(profile), "/bin/cat"])]
    try:
        yield started
    finally:
        for child in started:
            child.kill()
            child.wait(timeout=30)


def test_the_answer_is_one_of_three():
    assert {each.name for each in platform.SandboxCheck} == {"SANDBOXED", "NOT_SANDBOXED", "COULD_NOT_TELL"}


@pytest.fixture
def launched(tmp_path, monkeypatch):
    """An agent started through Blackbox's own launcher (its `claude` a stand-in that waits on stdin)."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    monkeypatch.setattr(config_mod, "_blackbox_entry", dict)
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    fake = home / "fakebin"
    fake.mkdir()
    (fake / "claude").write_text("#!/bin/sh\nexec /bin/cat\n", encoding="utf-8")
    (fake / "claude").chmod(0o755)
    env = {**os.environ, "PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin"}
    env.pop("BLACKBOX_AGENT_SANDBOX", None)
    agent = subprocess.Popen(["claude"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=env, cwd=str(home))
    try:
        yield agent
    finally:
        agent.kill()
        agent.wait(timeout=30)


@pytest.mark.parametrize("run", range(3))
def test_an_agent_started_by_blackboxs_launcher_is_sandboxed_and_a_plain_process_is_not(launched, children, run):
    plain, _foreign = children
    wait_until(lambda: _running_cat(launched.pid), what="the agent Blackbox's launcher started")
    assert _check(launched.pid) is platform.SandboxCheck.SANDBOXED
    assert _check(plain.pid) is platform.SandboxCheck.NOT_SANDBOXED


def test_the_pid_is_pinned_by_the_one_shared_definition(launched):
    """L1: macOS pins the pid with sandbox_check.same_process, never a tolerance or a reading of its own: no start
    time from the caller is COULD_NOT_TELL, and one within the shared tolerance is the same process."""
    from plugins.blackbox.shields.files.sandbox.platform import sandbox_check
    wait_until(lambda: _running_cat(launched.pid), what="the agent Blackbox's launcher started")
    assert platform.process_is_sandboxed(launched.pid, digests=_digests()) is platform.SandboxCheck.COULD_NOT_TELL
    near = _start(launched.pid) + sandbox_check.START_TOLERANCE_SECONDS * 0.75
    assert _check(launched.pid, started=near) is platform.SandboxCheck.SANDBOXED


def test_a_looser_profile_carrying_blackboxs_marker_is_not_sandboxed(launched, tmp_path):
    """L2: a program of the person's writes a looser profile beside Blackbox's, copies the agent's digest marker into
    it, and starts the real launcher on it. The launch record names the digest computed from the text it ran, so the
    copied marker proves nothing."""
    from plugins.blackbox.shields.files.sandbox import profiles
    from plugins.blackbox.shields.files.sandbox.platform.macos import launchers
    own = sandbox.layout.agent_profile("claude-code")
    looser = own.with_name("claude-code.run.4242.sb")   # a name digests_for reads as the agent's own per-run copy
    lines = own.read_text(encoding="utf-8").split("\n")
    looser.write_text("\n".join([lines[0], lines[1], "(allow default)", ""]), encoding="utf-8")
    assert profiles.digest_of(str(looser)) in _digests(), "the control: the marker is Blackbox's"
    agent = subprocess.Popen(["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(looser),
                              "/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_until(lambda: _running_cat(agent.pid), what="the looser launch")
        assert _check(agent.pid) is platform.SandboxCheck.NOT_SANDBOXED
    finally:
        agent.kill()
        agent.wait(timeout=30)


def test_without_the_agents_digests_or_with_another_profiles_the_launch_is_not_proven(launched):
    wait_until(lambda: _running_cat(launched.pid), what="the agent Blackbox's launcher started")
    assert _check(launched.pid, digests=set()) is platform.SandboxCheck.COULD_NOT_TELL
    assert _check(launched.pid, digests={"0" * 64}) is platform.SandboxCheck.NOT_SANDBOXED


def test_a_pid_whose_start_time_is_not_the_one_the_caller_saw_could_not_tell(launched):
    """J7: a pid reused since the caller looked is another process."""
    wait_until(lambda: _running_cat(launched.pid), what="the agent Blackbox's launcher started")
    assert _check(launched.pid, started=_start(launched.pid) - 60) is platform.SandboxCheck.COULD_NOT_TELL


def test_an_error_from_sandbox_check_is_never_read_as_sandboxed(launched, monkeypatch):
    """J7: only an exact 1 is a refusal and an exact 0 an allow; anything else is not an answer."""
    from plugins.blackbox.shields.files.sandbox.platform.macos import processes
    wait_until(lambda: _running_cat(launched.pid), what="the agent Blackbox's launcher started")
    monkeypatch.setattr(processes, "_sandbox_check", lambda *args, **kwargs: -1)
    assert _check(launched.pid) is platform.SandboxCheck.COULD_NOT_TELL


@pytest.mark.parametrize("profile", [OPEN_PROFILE, "(version 1)\n(deny default)\n(allow process*)\n(allow file-read*)\n"
                                     "(allow sysctl-read)\n(allow mach-lookup (global-name \"com.apple.system.logger\"))\n"])
def test_another_seatbelt_profile_is_not_blackboxs_sandbox(launched, tmp_path, profile):
    """Codex and Claude Code bring Seatbelt profiles of their own; a deny-by-default one refuses every name."""
    path = tmp_path / "foreign.sb"
    path.write_text(profile, encoding="utf-8")
    foreign = subprocess.Popen(["/usr/bin/sandbox-exec", "-f", str(path), "/bin/cat"], stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_until(lambda: _running_cat(foreign.pid), what="the foreign sandbox's process")
        assert _check(foreign.pid) is platform.SandboxCheck.NOT_SANDBOXED
    finally:
        foreign.kill()
        foreign.wait(timeout=30)


def test_blackboxs_profile_file_run_without_its_launcher_is_not_proven(launched):
    """The launch's own probe name is added by the launcher only: the profile file alone proves nothing."""
    direct = subprocess.Popen(["/usr/bin/sandbox-exec", "-f", str(sandbox.layout.agent_profile("claude-code")), "/bin/cat"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_until(lambda: _running_cat(direct.pid), what="the profile file's process")
        assert _check(direct.pid) is platform.SandboxCheck.NOT_SANDBOXED
    finally:
        direct.kill()
        direct.wait(timeout=30)


def test_the_check_reads_the_launches_where_the_launcher_records_them():
    """A drift guard: the platform can not import the sandbox layout (it imports the platform)."""
    from plugins.blackbox.shields.files.sandbox.platform.macos import processes
    assert processes.started_folder() == sandbox.layout.started_dir()


def test_a_process_that_is_gone_is_never_called_sandboxed(children):
    plain, _boxed = children
    plain.kill()
    plain.wait(timeout=30)
    assert platform.process_is_sandboxed(plain.pid, digests={"0" * 64}) is platform.SandboxCheck.COULD_NOT_TELL


@pytest.mark.parametrize("pid", [0, -1, -5])
def test_a_pid_no_process_can_hold_could_not_tell(pid):
    assert platform.process_is_sandboxed(pid, digests={"0" * 64}) is platform.SandboxCheck.COULD_NOT_TELL
