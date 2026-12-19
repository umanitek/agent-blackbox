"""The sandbox's ``ps`` never shows other programs' environments (LOOP-001 cycle 23; a private
record).

Proven on macOS 27.2.1 (cycle 23): Seatbelt can not refuse the kernel call behind ``ps -E``
(KERN_PROCARGS2) — not even a blanket ``(deny sysctl-read)`` stops it, while it refuses every other
sysctl of the same program; XNU's handler checks only that the target has the same user id (DEC-172).
Only another user id per agent closes the call itself (map N1). What the sandbox CAN close is its
own ``ps``: the setuid-free copy Blackbox puts first on the sandboxed PATH now refuses ``-E`` and the
old-style ``e`` (``ps eww``), so an agent does not casually paste every program's tokens into its
transcript; every other use of ``ps`` works as before.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.platform.macos import tools as macos_tools

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_tools.PS, os.X_OK), reason="macOS's ps")
MARKER = "bb-ps-marker-71c3"


@pytest.fixture
def tools(tmp_path):
    assert macos_tools.refresh_tools(str(tmp_path))
    folder = tmp_path / macos_tools.TOOLS_FOLDER
    assert (folder / macos_tools.PS_REAL).exists()
    return folder


@pytest.fixture
def outside():
    program = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], env={"PATH": "/usr/bin:/bin", "BB_MARKER": MARKER})
    yield program.pid
    program.kill()
    program.wait()


def _ps(tools, *words: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([str(tools / "ps"), *words], capture_output=True, text=True, timeout=30, check=False,
                          env={**os.environ, **(env or {})})


@REAL
@pytest.mark.parametrize("words", [("-E", "-p"), ("-axE", "-p"), ("-p", "{pid}", "-E"), ("eww", "-p")])
def test_the_sandbox_ps_refuses_to_show_environments(tools, outside, words):
    asked = [word.replace("{pid}", str(outside)) for word in words] + ([str(outside)] if words[-1] == "-p" else [])
    done = _ps(tools, *asked)
    assert done.returncode != 0 and MARKER not in done.stdout and "environments" in done.stderr, (asked, done)
    assert MARKER in subprocess.run([macos_tools.PS, *asked], capture_output=True, text=True, check=False).stdout, \
        "control: the system ps shows it (LES-165)"


@REAL
def test_every_other_use_of_ps_still_works(tools, outside):
    assert str(outside) in _ps(tools, "-p", str(outside), "-o", "pid=").stdout
    assert "sleep" in _ps(tools, "-p", str(outside), "-o", "command=").stdout
    assert _ps(tools, "-ax", "-o", "pid=").returncode == 0
    assert _ps(tools, "aux").returncode == 0


def test_a_folder_made_by_the_unwrapped_layout_is_rebuilt(tmp_path, monkeypatch):
    folder = tmp_path / macos_tools.TOOLS_FOLDER
    folder.mkdir()
    (folder / "ps").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (folder / "ps").chmod(0o755)
    old = macos_tools._stamp().replace(" " + macos_tools._LAYOUT, "")
    (folder / ".macos").write_text(old, encoding="utf-8")
    if not old.strip():
        pytest.skip("no /bin/ps on this machine")
    assert macos_tools.refresh_tools(str(tmp_path)), "an old layout's folder is rebuilt"
    assert (folder / "ps").read_text(encoding="utf-8") == macos_tools.ps_wrapper()


@REAL
def test_the_legacy_command_mode_does_not_turn_dash_e_into_environments(tools, outside):
    """Cycle 23 review: ``COMMAND_MODE=legacy ps -e`` is ``-E`` (``man ps``); the agent sets its own
    environment, so the wrapper runs ps with COMMAND_MODE removed."""
    legacy = {"COMMAND_MODE": "legacy"}
    assert MARKER in subprocess.run([macos_tools.PS, "-e", "-p", str(outside)], capture_output=True, text=True, check=False,
                                    env={**os.environ, **legacy}).stdout, "control: legacy -e shows it (LES-165)"
    done = _ps(tools, "-e", "-p", str(outside), env=legacy)
    assert done.returncode == 0 and MARKER not in done.stdout and str(outside) in done.stdout
