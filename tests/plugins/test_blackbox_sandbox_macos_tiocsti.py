"""The macOS agent sandbox can not type into its terminal (LOOP-001 cycle 7, row N5 "typing into the
terminal (TIOCSTI) on macOS"; plugins/blackbox/shields/files/sandbox/platform/macos/profile.py
``_never``).

TIOCSTI pushes bytes into a terminal's input as if they were typed. An agent runs in the person's
terminal: what it pushes there is read by the person's shell — outside the sandbox — as soon as
the agent exits. Probed on macOS 27.2 (2026-12-12): a sandboxed program pushed ``Z⏎`` into its
controlling terminal and the terminal's reader got it. Refused by
``(deny file-ioctl (ioctl-command TIOCSTI))``: the push fails with EPERM, the terminal's other
controls (its size, its modes) still work.

The test uses a pseudo-terminal of its own (``pty.openpty``) as the child's controlling terminal:
nothing reaches the person's real terminal, so it runs everywhere on macOS (no live-probe gate).

Red on the base 343870ddbe: the push inside the sandbox reached the terminal.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import tagged

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")

#: In a pseudo-terminal of its own, the child (controlling it) pushes "Z" + newline with TIOCSTI and
#: reads what the terminal hands its reader; it also asks the terminal's size (must still work).
INJECT = """import fcntl, os, pty, select, struct, termios
master, slave = pty.openpty()
pid = os.fork()
if pid == 0:
    os.close(master)
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    try:
        for byte in (b"Z", b"\\n"):
            fcntl.ioctl(slave, termios.TIOCSTI, byte)
        pushed = "pushed"
    except OSError as error:
        pushed = f"refused-{error.errno}"
    ready, _, _ = select.select([slave], [], [], 1)
    got = os.read(slave, 8).strip().decode() if ready else "nothing"
    size = "size-ok" if len(fcntl.ioctl(slave, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))) == 8 else "size-bad"
    print(pushed, got or "empty", size, flush=True)
    os._exit(0)
os.close(slave)
os.waitpid(pid, 0)
"""


def _run(argv: list[str]) -> str:
    return subprocess.run([*argv, sys.executable, "-I", "-c", INJECT], capture_output=True, text=True, timeout=60,
                          check=False).stdout.strip()


@REAL
def test_a_sandboxed_program_can_not_type_into_its_terminal(tmp_path):
    assert _run([]) == "pushed Z size-ok"   # LES-165: without the sandbox the push reaches the terminal
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, Allowances()),
                       encoding="utf-8")
    for _ in range(3):   # LES-138: a sandbox rule is proven by repeated runs
        assert _run([macos_profile.SANDBOX_EXEC, "-f", str(profile)]) == "refused-1 nothing size-ok"


@pytest.mark.parametrize("allowances", [Allowances(), Allowances(lifted=frozenset({"docker", "camera-mic", "local-ports"}))])
def test_every_rendered_profile_refuses_tiocsti_after_the_never_mark(tmp_path, allowances):
    """Runs on every OS (CI included): the rule is in the never-list, whatever the permissions."""
    text = macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances)
    assert text.index(tagged(["(deny file-ioctl (ioctl-command TIOCSTI))"], macos_profile.PROTECTED)[0]) > text.index(macos_profile.NEVER_MARK)
