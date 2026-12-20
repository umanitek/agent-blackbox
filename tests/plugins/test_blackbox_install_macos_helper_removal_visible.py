"""Removing system protection still calls a REALLY missing helper damaged where the person can look (BB-070's
other side: the fix for a hidden helper must not hide real damage).

The installer's real remove_system_protection, with a helper folder the person CAN enter: a present helper is
uninstalled through sudo; a missing one is called damaged and nothing runs as root.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tests.plugins.test_blackbox_installer_boot import _top_level_function


def _remove(tmp_path, present: bool) -> str:
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    netd = tmp_path / "netd"
    netd.mkdir(mode=0o755)
    helper = netd / "blackbox-netd"
    if present:
        helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        helper.chmod(0o755)
    daemon = tmp_path / "ai.umanitek.blackbox.netd.plist"
    daemon.write_text("<plist/>\n", encoding="utf-8")
    script = "\n".join([
        "step() { echo \"STEP $*\"; }", "ok() { echo \"OK $*\"; }", "err() { echo \"ERR $*\"; }", "forget_sudo() { :; }",
        "sudo_with_tty() { echo \"SUDO $*\"; return 0; }",
        f"BLACKBOX_HELPER_PROGRAM='{helper}'", f"BLACKBOX_HELPER_DAEMON='{daemon}'", f"BLACKBOX_HELPER_HOME='{netd}'",
        f"BLACKBOX_HELPER_KEY_DIR='{tmp_path}/key'", "BLACKBOX_ADMIN_PROMPT='macOS asks for your admin password'",
        "BLACKBOX_UNDO_HARDENING=false", _top_level_function("remove_system_protection"),
        "if remove_system_protection; then echo RESULT-0; else echo RESULT-1; fi",
    ])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False).stdout


def test_a_visible_missing_helper_is_called_damaged_and_nothing_runs_as_root(tmp_path):
    said = _remove(tmp_path, present=False)
    assert "damaged" in said and "SUDO " not in said and said.strip().endswith("RESULT-1"), said


def test_a_visible_present_helper_is_uninstalled(tmp_path):
    said = _remove(tmp_path, present=True)
    assert "SUDO " in said and " uninstall" in said and said.strip().endswith("RESULT-0"), said
