"""Ctrl+C in ``blackbox setup``: the installer puts the machine back, and setup waits until it has (BB-INSTALL-012).

Python kills the program ``subprocess.run`` started 0.25 s after Ctrl+C, so the installer's rollback was cut short: files half
put back, its lock left behind. A second Ctrl+C reaches the installer too, whose rollback had gone back to dying of it.

The real ``cmd_setup`` and the installer's own exit code, in a session of their own; Ctrl+C is what a terminal sends: the
signal to every process of the group.

BB-INSTALL-015: macOS's bash 3.2 leaves the timer of a ``read -t`` armed when Ctrl+C ends it. It ran out during the rollback,
and bash then looped at full CPU for good, the machine half put back.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tests.waiting import wait_until

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
pytestmark = [pytest.mark.live_system_guard_bypass,   # signals go to this test's own process group alone
              pytest.mark.skipif(os.name == "nt", reason="the POSIX installer and its signals")]
SETUP = """
import argparse, signal, sys
signal.signal(signal.SIGINT, signal.default_int_handler)   # as in a terminal; a test run in the background may ignore Ctrl+C
from plugins.blackbox import setup
setup._hermes_bin = lambda: "/usr/local/bin/hermes"
setup._installer_command = lambda store: ["bash", sys.argv[1]]
raise SystemExit(setup.cmd_setup(argparse.Namespace(store=None)))
"""


def _function(name: str) -> str:
    start = INSTALLER.index(f"\n{name}() {{\n") + 1
    return INSTALLER[start:INSTALLER.index("\n}\n", start) + 3]


@pytest.mark.parametrize("times", [1, 2])
def test_ctrl_c_lets_the_installer_finish_putting_the_machine_back(tmp_path, times):
    script = tmp_path / "install.sh"
    script.write_text("\n".join([
        "set -euo pipefail", f"INSTALL_RECORD_DIR={tmp_path}/record", "INSTALL_RECORD_COMMITTED=false; INSTALL_RECORD_KEEP=false", 'mkdir "$INSTALL_RECORD_DIR"',
        "forget_helper_download() { :; }", f"release_install_lock() {{ : >{tmp_path}/lock-given-back; }}",
        # Longer than Python's 0.25 s, in several programs, as the real one.
        f"rollback_install() {{ : >{tmp_path}/began; for _ in 1 2 3 4 5 6; do sleep 0.2; done; : >{tmp_path}/put-back; }}",
        _function("install_record_on_exit"), "trap install_record_on_exit EXIT", "trap 'exit 130' INT", "trap 'exit 143' TERM",
        f": >{tmp_path}/installing", "for _ in $(seq 300); do sleep 0.1; done"]), encoding="utf-8")
    env = {**os.environ, "HOME": str(tmp_path), "HERMES_HOME": str(tmp_path / ".hermes"), "BLACKBOX_HOME": str(tmp_path / ".hermes/blackbox"),
           "PYTHONPATH": str(ROOT)}
    setup = subprocess.Popen([sys.executable, "-P", "-c", SETUP, str(script)], env=env, start_new_session=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for reached in ("installing", "began")[:times]:
            wait_until((tmp_path / reached).exists, timeout=60, what=reached)
            os.killpg(setup.pid, signal.SIGINT)
        said = setup.communicate(timeout=60)[0]
    finally:
        if setup.poll() is None:
            os.killpg(setup.pid, signal.SIGKILL)
            setup.wait(30)
    assert (tmp_path / "put-back").exists() and (tmp_path / "lock-given-back").exists(), said
    assert setup.returncode == 130 and "Traceback" not in said, said


@pytest.mark.parametrize("question, seconds", [("ask_block_mode", "BLACKBOX_MODE_PROMPT_SECONDS"),
                                               ("ask_protect_every_agent", "BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS")])
def test_ctrl_c_at_a_timed_question_lets_the_rollback_finish(tmp_path, question, seconds):
    """The system's own bash, as the installer runs under; the rollback goes on for longer than the question would have waited."""
    import pty   # not there on Windows

    script = tmp_path / "install.sh"
    script.write_text("\n".join([
        "set -euo pipefail", f"INSTALL_RECORD_DIR={tmp_path}/record", "INSTALL_RECORD_COMMITTED=false; INSTALL_RECORD_KEEP=false",
        'mkdir "$INSTALL_RECORD_DIR"', f"{seconds}=2", "step() { :; }", "forget_helper_download() { :; }",
        f"release_install_lock() {{ : >{tmp_path}/lock-given-back; }}",
        f"rollback_install() {{ for _ in 1 2 3 4 5 6; do sleep 0.5; done; : >{tmp_path}/put-back; }}",
        _function("install_record_on_exit"), _function(question),
        "trap install_record_on_exit EXIT", "trap 'exit 130' INT", "trap 'exit 143' TERM", f"{question} || true"]), encoding="utf-8")
    pid, terminal = pty.fork()
    if pid == 0:
        signal.signal(signal.SIGINT, signal.SIG_DFL)   # a test run in the background may ignore Ctrl+C, and its programs with it
        os.execv("/bin/bash", ["/bin/bash", str(script)])
    ended = None
    try:
        asked = b""
        while b"] (" not in asked:
            asked += os.read(terminal, 1024)
        # The prompt is printed just before the read; bash sleeps only once it waits in that.
        wait_until(lambda: subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=10,
                                          check=False).stdout.strip().startswith("S"), timeout=10, what="the read that waits")
        os.write(terminal, b"\x03")
        os.set_blocking(terminal, False)

        def over() -> bool:
            nonlocal ended
            try:   # a program on macOS ends only once its terminal's output was read
                os.read(terminal, 1024)
            except OSError:
                pass
            done, status = os.waitpid(pid, os.WNOHANG)
            ended = os.waitstatus_to_exitcode(status) if done else None
            return bool(done)
        wait_until(over, timeout=15, what="the rollback's end")
    finally:
        if ended is None:
            os.kill(pid, signal.SIGKILL)
        os.close(terminal)
        if ended is None:
            os.waitpid(pid, 0)
    assert ended == 130 and (tmp_path / "put-back").exists() and (tmp_path / "lock-given-back").exists()
