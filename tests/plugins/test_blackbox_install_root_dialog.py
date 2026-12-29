"""The installer's root step with nobody at a terminal: setup started from the dashboard's Set up (DEC-355). Runs the
real shell functions from scripts/blackbox-install.sh. Contracts:

* ``BLACKBOX_ROOT_RUNNER`` is honoured only when it resolves to THIS install's own ``setup/elevate/__main__.py``, and
  that file and every folder above it are held by root or this person and writable by no one else (a sticky folder
  root holds, like /tmp, is no one else's to change);
* with it, "nobody is at a terminal" is no obstacle, and the install hands the checked download to elevate's own
  folder and runs elevate's ``install`` — never ``sudo -n`` — then removes the handed-over copy;
* a failed or cancelled window is said with the terminal command; no second window is opened to roll back.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = REPO_ROOT / "scripts" / "blackbox-install.sh"
FUNCTIONS = ("root_runner_ok", "root_dialog_wanted", "root_step_with_dialog", "helper_obstacle", "install_system_protection")


def _function(name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", text, re.MULTILINE | re.DOTALL)
    assert match is not None, f"{name}() not found"
    return match.group(0)


@pytest.fixture()
def plugin(tmp_path):
    """A stand-in plugin whose elevate records the action it was run with and answers *exit* (in tmp/answer)."""
    root = tmp_path / "home" / "plugin"
    elevate = root / "setup" / "elevate"
    elevate.mkdir(parents=True)
    for folder in (root, root / "setup", elevate):
        (folder / "__init__.py").write_text("", encoding="utf-8")
    (elevate / "__main__.py").write_text(
        "import os, sys\n"
        "def main(argv):\n"
        "    home = os.environ['BLACKBOX_HOME']\n"
        "    drop = os.path.join(home, 'setup', 'helper-download', 'blackbox-netd')\n"
        f"    with open(r'{tmp_path / 'elevate-calls'}', 'a') as log:\n"
        "        log.write(' '.join(argv) + (' with-download' if os.path.isfile(drop) else '') + '\\n')\n"
        f"    return int(open(r'{tmp_path / 'answer'}').read() or 0)\n", encoding="utf-8")
    (tmp_path / "answer").write_text("0", encoding="utf-8")
    for path in (tmp_path, tmp_path / "home", root, root / "setup", elevate):
        path.chmod(0o755)
    return root


def _shell(tmp_path: Path, plugin: Path, body: str, runner: str | None = None, tty: bool = False) -> subprocess.CompletedProcess:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "sudo").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{tmp_path}/sudo-calls"\nexit 1\n', encoding="utf-8")
    (bin_dir / "sudo").chmod(0o755)
    venv = tmp_path / "venv" / "bin"
    venv.mkdir(parents=True, exist_ok=True)
    if not (venv / "python").exists():
        (venv / "python").symlink_to(sys.executable)
    download = tmp_path / "download"
    download.mkdir(exist_ok=True)
    (download / "blackbox-netd").write_bytes(b"the helper")
    script = "\n".join([
        'step() { printf -- "-> %s\\n" "$1"; }', 'ok() { printf "OK %s\\n" "$1"; }', 'warn() { printf "WARN %s\\n" "$1"; }',
        'OS=macos', 'systemd_unavailable() { return 1; }', 'system_sudo() { printf sudo; }',
        # an administrator of this (faked) Mac on any OS: the real `id -Gn` of a Linux bench lists no admin group
        'id() { if [ "${1:-}" = -Gn ]; then echo "staff admin"; else command id "$@"; fi; }',
        f'blackbox_terminal_here() {{ return {0 if tty else 1}; }}', 'forget_sudo() { :; }',
        'forget_helper_download() { BLACKBOX_HELPER_FOLDER=""; }', 'move_helper_key_to_its_place() { :; }',
        'sudo_with_tty() { "$(system_sudo)" -n "$@"; }', 'helper_as_root_script() { echo "root script"; }',
        f'VENV_DIR="{tmp_path / "venv"}"', f'BLACKBOX_PLUGIN_DIR="{plugin}"', f'BLACKBOX_HOME="{tmp_path / "bb"}"',
        f'BLACKBOX_HELPER_FOLDER="{download}"', 'BLACKBOX_HELPER_CHECKED_SHA=abc', f'BLACKBOX_HELPER_KEY_DIR="{tmp_path}/keys"',
        'BLACKBOX_ADMIN_PROMPT="it asks for your password here in the terminal"', 'BLACKBOX_SETUP_ONLY=true',
        *((f'BLACKBOX_ROOT_RUNNER="{runner}"',) if runner is not None else ()),
        *(_function(name) for name in FUNCTIONS),
        body,
    ])
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, check=False,
                          env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}, stdin=subprocess.DEVNULL,
                          start_new_session=True)


def _own(plugin: Path) -> str:
    return str(plugin / "setup" / "elevate" / "__main__.py")


def test_only_this_installs_own_elevate_is_honoured(tmp_path, plugin):
    other = tmp_path / "home" / "other.py"
    other.write_text("", encoding="utf-8")
    assert _shell(tmp_path, plugin, "root_runner_ok", runner=_own(plugin)).returncode == 0
    assert _shell(tmp_path, plugin, "root_runner_ok", runner=str(other)).returncode != 0
    assert _shell(tmp_path, plugin, "root_runner_ok", runner="").returncode != 0
    assert _shell(tmp_path, plugin, "root_runner_ok").returncode != 0


@pytest.mark.parametrize("loose", ["file", "folder", "plugin"])
def test_an_elevate_someone_else_may_change_is_not_honoured(tmp_path, plugin, loose):
    target = {"file": plugin / "setup" / "elevate" / "__main__.py", "folder": plugin / "setup" / "elevate",
              "plugin": plugin}[loose]
    target.chmod(0o777 if target.is_dir() else 0o666)
    assert _shell(tmp_path, plugin, "root_runner_ok", runner=_own(plugin)).returncode != 0


def test_with_the_runner_nobody_at_a_terminal_is_no_obstacle(tmp_path, plugin):
    assert "terminal" in _shell(tmp_path, plugin, "helper_obstacle").stdout
    assert _shell(tmp_path, plugin, "helper_obstacle", runner=_own(plugin)).stdout.strip() == ""


def test_the_install_runs_elevate_with_the_download_handed_over_never_sudo(tmp_path, plugin):
    done = _shell(tmp_path, plugin, "install_system_protection; echo code=$?", runner=_own(plugin))
    assert "code=0" in done.stdout, done.stdout + done.stderr
    assert (tmp_path / "elevate-calls").read_text(encoding="utf-8").splitlines() == ["install with-download"]
    assert not (tmp_path / "sudo-calls").exists()
    assert not (tmp_path / "bb" / "setup" / "helper-download").exists()   # the handed-over copy is gone
    assert "password window" in done.stdout


def test_a_failed_window_is_said_with_the_terminal_command_and_opens_no_second_one(tmp_path, plugin):
    (tmp_path / "answer").write_text("1", encoding="utf-8")
    done = _shell(tmp_path, plugin, "install_system_protection; echo code=$?", runner=_own(plugin))
    assert "code=1" in done.stdout and "hermes blackbox setup" in done.stdout
    assert (tmp_path / "elevate-calls").read_text(encoding="utf-8").splitlines() == ["install with-download"]
    assert not (tmp_path / "sudo-calls").exists()


def test_at_a_terminal_sudo_is_used_as_before(tmp_path, plugin):
    _shell(tmp_path, plugin, "install_system_protection", runner=_own(plugin), tty=True)
    assert not (tmp_path / "elevate-calls").exists() and (tmp_path / "sudo-calls").exists()


def test_both_installer_copies_stay_byte_identical():
    assert INSTALL_SH.read_bytes() == (REPO_ROOT / "plugins" / "blackbox" / "setup" / "blackbox-install.sh").read_bytes()
