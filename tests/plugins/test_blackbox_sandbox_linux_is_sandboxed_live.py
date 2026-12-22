"""``process_is_sandboxed`` on a REAL Linux kernel, with the installed (root-owned) launcher (security review §J2/J3).

Each case starts a real process and asks about it from outside, as the dashboard does:

* the launcher on the policy Blackbox rendered, in its cgroup scope: SANDBOXED;
* the same with no user systemd reachable, so no scope (J3): SANDBOXED, never a false HIGH;
* every mark made by a shell line — ``systemd-run --user --scope`` named like the launcher's scope, ``unshare``,
  ``setpriv --no-new-privs`` — without the launcher (J2): NOT_SANDBOXED;
* the real launcher on a policy Blackbox did not render (J2): NOT_SANDBOXED;
* a start time that is not the process's (J3, the pin): COULD_NOT_TELL.
* through Elias's real caller (``session_check.check``: psutil's start time, the digests Blackbox wrote): the launcher's
  agent SANDBOXED, an agent started round it NOT, and a looser policy claiming Blackbox's digest NOT (L1, L2).

It needs the INSTALLED launcher (``profile.SANDBOX``, held by root: the check trusts no other copy). The gate and
``BLACKBOX_REQUIRE_SANDBOX_LIVE=1`` are ``tests/plugins/_blackbox_linux_live.py``.
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox import permissions, profiles
from plugins.blackbox.shields.files.sandbox.permissions.model import Settings
from plugins.blackbox.shields.files.sandbox.platform.linux import profile, sandboxed
from plugins.blackbox.shields.files.sandbox.platform.sandbox_check import process_started
from plugins.blackbox.shields.files.sandbox.platform.root_owned import held_by_root
from plugins.blackbox.shields.files.sandbox.platform.sandbox_check import SandboxCheck
from tests.plugins._blackbox_linux_live import cannot_run, live_launcher
from tests.waiting import wait_until

#: How long a started process may take to appear (a loaded bench).
APPEAR_SECONDS = 20


@pytest.fixture
def bench(monkeypatch):
    launcher = live_launcher()
    if os.path.realpath(launcher) != os.path.realpath(profile.SANDBOX) or not held_by_root(profile.SANDBOX):
        cannot_run(f"the check trusts only the installed, root-held launcher at {profile.SANDBOX}")
    # WHY /var/tmp, not tmp_path (/tmp/pytest-of-…): the launcher gives the agent its own /tmp before it makes the
    # agent's runtime folder beside the policy, so a Blackbox home under /tmp is not there for it (exit 126; real
    # installs keep it under /home). /var/tmp is the system's, and the folder is removed after.
    home = Path(os.path.realpath(tempfile.mkdtemp(prefix="bb-live-", dir="/var/tmp"))) / "home"
    folder = home / ".hermes" / "blackbox" / "sandbox"
    folder.mkdir(parents=True, mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    started: list[subprocess.Popen] = []
    yield {"home": home, "folder": folder, "started": started}
    for process in started:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=30)
    shutil.rmtree(home.parent, ignore_errors=True)


def _user_systemd() -> None:
    """A run in a scope needs the person's own systemd: under ``scripts/run_tests.sh`` (``env -i``: no
    ``XDG_RUNTIME_DIR``) the launcher starts agents without one, so a scope case can not run there."""
    run = shutil.which("systemd-run")
    if not os.environ.get("XDG_RUNTIME_DIR") or run is None or subprocess.run(
            [run, "--user", "--scope", "--quiet", "--collect", "true"], capture_output=True, timeout=60, check=False).returncode != 0:
        cannot_run("no user systemd reachable here (a scope needs one; the runner starts tests under env -i)")


def _policy(bench, agent: str) -> tuple[str, str]:
    """Blackbox's rendered policy for *agent*, written where the plugin writes it: (path, digest)."""
    allowed = permissions.allowances(Settings(), agent, str(bench["home"]))
    text = profiles.render_signed(sandbox.policy(ShieldMode(enabled=True)), allowed, agent=agent)
    path = bench["folder"] / f"{agent}{profile.PROFILE_SUFFIX}"
    path.write_text(text, encoding="utf-8")
    return str(path), profiles.digest_of(str(path))


def _start(bench, argv: list[str], env: dict | None = None) -> int:
    """Start *argv* ending in a marked ``sleep``; the pid of the marked process once it shows."""
    mark = f"bb-check-{os.getpid()}-{len(bench['started'])}"
    command = [*argv, "/bin/bash", "-c", f"exec -a {mark} sleep 120"]
    bench["started"].append(subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    return wait_until(lambda: _marked(mark), timeout=APPEAR_SECONDS, what=f"the process of {command}")


def _marked(mark: str) -> int:
    for path in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(path, "rb") as handle:
                if handle.read(256).split(b"\0")[0] == mark.encode():
                    return int(path.split("/")[2])
        except OSError:
            continue
    return 0


def _start_time(pid: int) -> float:
    """What the session check passes: ``sandbox_check.process_started``."""
    started = process_started(pid)
    assert started is not None
    return started


def _check(bench, pid: int, digest: str, **options) -> SandboxCheck:
    options = {"digests": {digest}, "started": _start_time(pid), "policy_folder": str(bench["folder"]), **options}
    return sandboxed.process_is_sandboxed(pid, **options)


def test_the_launcher_on_blackboxs_policy_in_its_scope_is_sandboxed(bench):
    _user_systemd()
    policy, digest = _policy(bench, "claude-code")
    pid = _start(bench, [profile.SANDBOX, "run", "--policy", policy, "--"])
    assert "blackbox-agents.slice/blackbox-agent-" in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    assert _check(bench, pid, digest) is SandboxCheck.SANDBOXED


def test_the_launcher_without_a_scope_is_sandboxed_j3(bench):
    policy, digest = _policy(bench, "claude-code")
    env = {key: value for key, value in os.environ.items() if key not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}
    pid = _start(bench, [profile.SANDBOX, "run", "--policy", policy, "--"], env=env)
    assert "blackbox-agents.slice" not in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    assert _check(bench, pid, digest) is SandboxCheck.SANDBOXED


def test_every_mark_made_by_a_shell_line_without_the_launcher_is_not_sandboxed_j2(bench):
    _user_systemd()
    _policy_path, digest = _policy(bench, "claude-code")
    tools = [shutil.which(name) for name in ("systemd-run", "unshare", "setpriv")]
    if None in tools:
        cannot_run(f"needs systemd-run, unshare and setpriv: {tools}")
    systemd_run, unshare, setpriv = tools
    pid = _start(bench, [systemd_run, "--user", "--scope", "--quiet", "--collect", "--slice=blackbox-agents.slice",
                         f"--unit=blackbox-agent-{digest[:12]}-{os.getpid():x}.scope", "--",
                         unshare, "--user", "--map-root-user", "--mount", setpriv, "--no-new-privs"])
    assert f"blackbox-agent-{digest[:12]}" in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8"), "the forged scope"
    assert _check(bench, pid, digest) is SandboxCheck.NOT_SANDBOXED


def test_the_real_launcher_on_a_policy_blackbox_did_not_render_is_not_sandboxed_j2(bench):
    _ours, digest = _policy(bench, "claude-code")
    other, other_digest = _policy(bench, "someone-else")
    assert other_digest != digest
    pid = _start(bench, [profile.SANDBOX, "run", "--policy", other, "--"])
    assert _check(bench, pid, digest) is SandboxCheck.NOT_SANDBOXED


def test_a_start_time_that_is_not_the_processs_is_could_not_tell_j3(bench):
    policy, digest = _policy(bench, "claude-code")
    pid = _start(bench, [profile.SANDBOX, "run", "--policy", policy, "--"])
    assert _check(bench, pid, digest, started=_start_time(pid) + 1.0) is SandboxCheck.COULD_NOT_TELL


def _through_the_session_check(bench, monkeypatch, pid: int, agent: str = "claude-code"):
    """Elias's real caller, as the hooks run it at a session start: session_check.check(agent, session, pid, started)
    with the start time the hook saw (K8). Only which
    agents the person sandboxes is set here (the mode file is the dashboard's)."""
    from plugins.blackbox.shields.files.sandbox import session_check
    monkeypatch.setattr(session_check, "chosen", lambda _mode: {agent})
    return session_check.check(agent, f"live-{pid}", pid, started=process_started(pid))   # K8: the hook passes it


def _agent_profile(bench, agent: str = "claude-code") -> str:
    """The agent's own profile, rendered and written where Blackbox writes it (``layout.agent_profile``)."""
    from plugins.blackbox.shields.files.sandbox.layout import agent_profile
    allowed = permissions.allowances(Settings(), agent, str(bench["home"]))
    path = agent_profile(agent)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(profiles.render_signed(sandbox.policy(ShieldMode(enabled=True)), allowed, agent=agent), encoding="utf-8")
    return str(path)


def test_through_the_session_check_an_agent_under_the_launcher_is_sandboxed_l1(bench, monkeypatch):
    """Security review L1/L2: the real caller passes psutil's start time and the digests Blackbox wrote; the Linux check
    pins with the same clock and computes the digest from the policy's text, so a real sandboxed agent reads SANDBOXED."""
    pid = _start(bench, [profile.SANDBOX, "run", "--policy", _agent_profile(bench), "--"])
    assert _through_the_session_check(bench, monkeypatch, pid) is SandboxCheck.SANDBOXED


def test_through_the_session_check_an_agent_started_round_the_launcher_is_not_sandboxed(bench, monkeypatch):
    _agent_profile(bench)
    pid = _start(bench, ["/usr/bin/env"])
    assert _through_the_session_check(bench, monkeypatch, pid) is SandboxCheck.NOT_SANDBOXED


def test_through_the_session_check_a_looser_policy_claiming_blackboxs_digest_is_not_sandboxed_l2(bench, monkeypatch):
    """The person's own program writes a looser policy whose marker line claims Blackbox's digest, and starts the real
    launcher on it: the text-computed digest is not Blackbox's."""
    ours = Path(_agent_profile(bench))
    text = ours.read_text(encoding="utf-8")
    loose = ours.with_name("claude-code.once.policy")
    looser = "\n".join(line for line in text.split("\n") if "/.claude" not in line)   # the hook settings left open
    assert looser != text
    loose.write_text(looser, encoding="utf-8")
    pid = _start(bench, [profile.SANDBOX, "run", "--policy", str(loose), "--"])
    assert _through_the_session_check(bench, monkeypatch, pid) is SandboxCheck.NOT_SANDBOXED
