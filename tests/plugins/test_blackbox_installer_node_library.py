"""The Linux pre-flight installs Node's libatomic.so.1 before anything changes (BB-LINUX-129).

Live round 2026-12-24 (fresh Ubuntu 24.04.5 arm64 desktop, sudo asking a password): the pre-flight passed
without checking libatomic1; the helper was installed; then Hermes's setup staged its Node, which links
libatomic.so.1, tried `sudo -n apt-get install -y libatomic1` (no password there: it fails), and the install
rolled back. The installer's real functions run in bash with a PATH of fakes: the linker's list, the package
manager and sudo at the terminal.

Contracts:
* present: said, no sudo;
* missing with apt-get (or dnf): installed through sudo at the terminal, sudo forgotten after, said;
* missing and not installed (no terminal, a refused password, no package manager): the install stops before
  anything changed, naming the command to run;
* the pre-flight runs it; on macOS it does nothing.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
STUBS = """
err() { echo "ERR $1"; }
ok() { echo "OK $1"; }
step() { echo "STEP $1"; }
system_sudo() { echo fake-sudo; }
fake-sudo() { echo "SUDO $*" >> "$LOG"; }
sudo_with_tty() { echo "SUDO-TTY $*" >> "$LOG"; [ -n "$GRANT" ] && touch "$HAVE"; return 0; }
"""


def _run(tmp_path, system: str = "Linux", present: bool = False, manager: str | None = "apt-get", grant: bool = True,
         call: str = "preflight_node_library") -> tuple[subprocess.CompletedProcess, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    have = tmp_path / "have-libatomic"
    if present:
        have.touch()
    (bin_dir / "uname").write_text(f"#!/bin/sh\necho {system}\n", encoding="utf-8")
    (bin_dir / "ldconfig").write_text(f"#!/bin/sh\necho 'libc.so.6 (libc6) => /lib/libc.so.6'\n"
                                      f"[ -e {have} ] && echo 'libatomic.so.1 (libc6) => /lib/libatomic.so.1'\nexit 0\n", encoding="utf-8")
    if manager:
        (bin_dir / manager).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    for tool in bin_dir.iterdir():
        tool.chmod(0o755)
    found = shutil.which("touch", path="/usr/bin:/bin")
    if found and not (bin_dir / "touch").exists():
        (bin_dir / "touch").symlink_to(found)   # the only tool the stubs use; no real package manager on PATH
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), [call],
                                       provided={"err", "ok", "step", "system_sudo", "sudo_with_tty", "heading",
                                                 "preflight_one_checkout", "preflight_other_launchers", "preflight_disk",
                                                 "preflight_memory", "preflight_network", "preflight_store_choice",
                                                 "preflight_system_protection"})
    others = "".join(f"{name}() {{ :; }}\n" for name in ("heading", "preflight_one_checkout", "preflight_other_launchers", "preflight_disk",
                                                       "preflight_memory", "preflight_network", "preflight_store_choice",
                                                       "preflight_system_protection"))
    log = tmp_path / "sudo.log"
    script = f"set -euo pipefail\n{STUBS}{others}LOG={log}\nHAVE={have}\nGRANT={'yes' if grant else ''}\n{functions}\n{call}\n"
    done = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": str(bin_dir)})
    return done, log.read_text(encoding="utf-8") if log.exists() else ""


def test_present_is_said_and_asks_nothing(tmp_path):
    done, sudo = _run(tmp_path, present=True)
    assert done.returncode == 0 and "OK Node's library libatomic.so.1: present" in done.stdout and sudo == ""


@pytest.mark.parametrize("manager, words", [("apt-get", "apt-get install -y libatomic1"), ("dnf", "dnf install -y libatomic")])
def test_missing_is_installed_through_sudo_at_the_terminal_and_sudo_forgotten(tmp_path, manager, words):
    """Red on the base: nothing checked it, so Hermes's setup failed after the helper was installed."""
    done, sudo = _run(tmp_path, manager=manager)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "OK Node's library libatomic.so.1: installed" in done.stdout
    assert sudo.splitlines() == [f"SUDO-TTY {words}", "SUDO -k"]


@pytest.mark.parametrize("manager, grant", [("apt-get", False), (None, True)])
def test_not_installed_stops_before_anything_changes_naming_the_command(tmp_path, manager, grant):
    done, _sudo = _run(tmp_path, manager=manager, grant=grant)
    assert done.returncode == 1
    assert "ERR Node.js needs libatomic.so.1" in done.stdout and "sudo apt-get install -y libatomic1" in done.stdout


def test_the_preflight_runs_it_and_macos_needs_none(tmp_path):
    done, sudo = _run(tmp_path, call="preflight_install")
    assert done.returncode == 0 and "libatomic1" in sudo, done.stdout + done.stderr
    mac = tmp_path / "mac"
    mac.mkdir()
    done, sudo = _run(mac, system="Darwin")
    assert done.returncode == 0 and sudo == "" and "libatomic" not in done.stdout
