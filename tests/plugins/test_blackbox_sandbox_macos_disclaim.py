"""An agent never inherits the terminal's privacy permissions (LOOP-001 cycle 45; the DOM-007 audit;
``platform/macos/disclaim.py``). macOS's privacy checks judge the RESPONSIBLE process, and every
program a terminal starts is the terminal's: an agent started from a terminal with Full Disk Access
used it silently. The launcher now starts the agent with its responsibility disclaimed.

Proven here through the kernel's own answer (responsibility_get_pid_responsible_for_pid), never by
opening a protected folder: that would make macOS ask the person on this Mac (LES-120). The TCC
effect itself (a granted terminal, an agent refused ~/Documents and ~/Desktop) is the VM proof.
Every test runs the REAL launcher and sandbox, 3 runs where it decides (LES-138).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import disclaim

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: Inside the sandbox: its pid, the pid macOS holds responsible for it, and its parent's responsible pid.
WHO = """import ctypes, os
libc = ctypes.CDLL(None)
print(os.getpid(), libc.responsibility_get_pid_responsible_for_pid(os.getpid()),
      libc.responsibility_get_pid_responsible_for_pid(os.getppid()))
"""


def _launch(tmp_path, allowances: Allowances, *argv: str, python: str = sys.executable, env=None) -> subprocess.CompletedProcess:
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    snapshot = tmp_path / "listening-ports"
    snapshot.write_text("", encoding="utf-8")
    runner = launchers.runner(owner=os.getuid(), listening=str(snapshot), python=python)
    return subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", str(profile), *argv],
                          capture_output=True, text=True, timeout=60, check=False, env=env)


def _started(tmp_path) -> list[int]:
    return [int((path.read_text(encoding="utf-8").split() or ["0"])[0]) for path in (tmp_path / "sandbox" / "started").iterdir()]


@REAL
@pytest.mark.parametrize("run", range(3))
def test_the_agent_is_responsible_for_itself_and_keeps_the_launchers_pid(tmp_path, run):
    done = _launch(tmp_path, Allowances(refused=frozenset({disclaim.PERMISSION})), sys.executable, "-c", WHO)
    pid, responsible, parents = map(int, done.stdout.split())
    assert responsible == pid, f"the agent answers for itself, not its launcher's terminal ({parents}): {done.stderr}"
    assert parents != pid and done.stderr == ""
    assert _started(tmp_path) == [pid], "exec in place: the pid the launcher recorded IS the agent"


@REAL
def test_allowed_the_agent_keeps_the_terminals_responsibility(tmp_path):
    """The control: the same launch with the permission allowed is the terminal's responsibility."""
    done = _launch(tmp_path, Allowances(), sys.executable, "-c", WHO)
    pid, responsible, parents = map(int, done.stdout.split())
    assert responsible != pid and responsible == parents


@REAL
def test_the_disclaimed_agent_gets_default_signals(tmp_path):
    """Python ignores SIGPIPE and an ignored signal survives exec: `yes | head` would then end with an error."""
    done = _launch(tmp_path, Allowances(refused=frozenset({disclaim.PERMISSION})), "/bin/sh", "-c", "/usr/bin/yes | /usr/bin/head -n 1")
    assert (done.stdout, done.stderr) == ("y\n", "")


@REAL
def test_without_the_engines_python_the_agent_starts_and_it_is_said(tmp_path):
    done = _launch(tmp_path, Allowances(refused=frozenset({disclaim.PERMISSION})), sys.executable, "-c", WHO,
                   python=str(tmp_path / "no-such-python"))
    pid, responsible, _parents = map(int, done.stdout.split())
    assert responsible != pid and f"blackbox: {disclaim.NOT_DISCLAIMED}" in done.stderr


def test_the_terminals_permissions_are_kept_by_default_and_disclaim_is_opt_in():
    """The founder superseded DEC-200: agents keep the terminal's grants by default (document work,
    managing the system); disclaiming is an opt-in strict setting per agent."""
    from plugins.blackbox.shields.files.sandbox import permissions
    from plugins.blackbox.shields.files.sandbox.places import build
    allowances = permissions.allowances(permissions.Settings(), "claude-code")
    assert disclaim.PERMISSION not in allowances.refused
    assert disclaim.DISCLAIM_MARK not in macos_profile.render(build([], [], [], "/x/canary"), "", allowances).splitlines()


@REAL
@pytest.mark.parametrize("locale", [{}, {"LANG": "en_US.UTF-8", "LC_CTYPE": "UTF-8"}])
def test_the_disclaimed_agent_gets_exactly_its_callers_environment(tmp_path, locale):
    """Verifier's Low on 3cc194367c: Python added LC_CTYPE and __CF_USER_TEXT_ENCODING when unset."""
    caller = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "EQ": "a=b=c", "EMPTY": "", **locale}
    seen = {}
    for name, refused in (("plain", frozenset()), ("disclaimed", frozenset({disclaim.PERMISSION}))):
        done = _launch(tmp_path / name, Allowances(refused=refused), "/usr/bin/env", "-0", env=caller)
        seen[name] = {entry.split("=", 1)[0]: entry.split("=", 1)[1] for entry in done.stdout.split("\0") if entry}
        seen[name].pop("GIT_TEMPLATE_DIR")   # the launcher's own: a folder of each launch's sandbox
    assert seen["disclaimed"] == seen["plain"]
    assert disclaim.HAD_ENV not in seen["disclaimed"]
