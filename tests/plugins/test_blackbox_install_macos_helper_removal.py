"""Removing system protection reaches the helper's own uninstall even though the person can not see into its folder.

Known issue BB-070 (live round M1, 2026-12-14, a fresh macOS install from the land tip): the helper is
installed at ``/Library/Application Support/Blackbox/netd/blackbox-netd`` inside a folder only root
may enter (``netd/`` is 0700). ``remove_system_protection`` checks ``[ ! -x "$helper" ]`` as the
person, who can not enter that folder, so ``--remove-system-protection`` says "The helper's files
are damaged" and stops. The helper's uninstall never runs, so DNS and the firewall are never put back.

Contract: with the daemon file present and the helper inside a folder the person can not enter,
the remover goes on to the helper's ``uninstall`` through sudo and never calls the files damaged.
The folder is stood in by a temp folder with mode 000, which an ordinary account can not enter the
same way it can not enter root's 0700 one.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tests.plugins.test_blackbox_installer_boot import _top_level_function


def _remove(tmp_path) -> str:
    """Runs the installer's real remove_system_protection against a helper the person can not see."""
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    if os.geteuid() == 0:
        pytest.skip("root enters any folder: the person's view can not be stood in for")
    netd = tmp_path / "netd"
    netd.mkdir()
    helper = netd / "blackbox-netd"
    helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    helper.chmod(0o755)
    daemon = tmp_path / "ai.umanitek.blackbox.netd.plist"
    daemon.write_text("<plist/>\n", encoding="utf-8")
    script = "\n".join([
        "step() { echo \"STEP $*\"; }", "ok() { echo \"OK $*\"; }", "err() { echo \"ERR $*\"; }",
        "forget_sudo() { :; }",
        "sudo_with_tty() { echo \"SUDO $*\"; return 0; }",   # stands in for the password prompt
        f"BLACKBOX_HELPER_PROGRAM='{helper}'", f"BLACKBOX_HELPER_DAEMON='{daemon}'",
        f"BLACKBOX_HELPER_HOME='{netd}'", f"BLACKBOX_HELPER_KEY_DIR='{tmp_path}/key'",
        "BLACKBOX_ADMIN_PROMPT='macOS asks for your admin password'", "BLACKBOX_UNDO_HARDENING=false",
        _top_level_function("remove_system_protection"),
        "if remove_system_protection; then echo RESULT-0; else echo RESULT-1; fi",
    ])
    netd.chmod(0o000)   # like root's 0700 netd/: the person can not enter it
    try:
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
    finally:
        netd.chmod(0o700)
    return done.stdout


def test_a_helper_in_a_folder_the_person_can_not_enter_is_uninstalled_not_called_damaged(tmp_path):
    said = _remove(tmp_path)
    assert "damaged" not in said, f"an installed helper was called damaged (BB-070):\n{said}"
    assert "SUDO " in said and " uninstall" in said, f"the helper's own uninstall never ran (BB-070):\n{said}"
    assert said.strip().endswith("RESULT-0"), said
