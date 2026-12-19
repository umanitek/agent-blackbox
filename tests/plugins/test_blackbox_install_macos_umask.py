"""Blackbox's macOS launchd jobs make files private by default: Umask 077 (LOOP-001 cycle 30, the
audit-log-modes Medium). Without a Umask, launchd's 022 leaves every file a job makes without an
explicit mode readable by every account on the Mac. That covers logs, the node's store and the
dashboard's audit trail. The modes a program sets itself are the Engine Lead's. This is the floor
beneath them.
"""

from __future__ import annotations

import plistlib
import re
import sys

import pytest

from tests.plugins.test_blackbox_installer_boot import _register_boot_service, _src

PRIVATE = 0o077


def test_the_node_login_item_runs_with_a_private_umask(tmp_path):
    _register_boot_service(tmp_path, "Darwin")
    plist = plistlib.loads((tmp_path / "Library" / "LaunchAgents" / "ai.umanitek.blackbox-dkg.plist").read_bytes())
    assert plist["Umask"] == PRIVATE


def test_every_launch_agent_the_installer_writes_runs_with_a_private_umask():
    """Completeness within the scope it names (LES-207): every plist document in the installer.
    The root helper's LaunchDaemon is written by the helper itself, and its own test covers it."""
    documents = re.findall(r"<plist version=\"1\.0\">.*?</plist>", _src(), re.DOTALL)
    assert len(documents) >= 3, "the node, the dashboard and the store read front"
    for document in documents:
        assert "<key>Umask</key><integer>63</integer>" in document, document[:200]
    assert 63 == PRIVATE


@pytest.mark.skipif(sys.platform != "darwin", reason="plutil is macOS's")
def test_launchd_reads_the_key_as_the_mode(tmp_path):
    """plutil parses the integer as launchd will (decimal 63 = 0o077)."""
    import subprocess
    path = tmp_path / "x.plist"
    path.write_bytes(plistlib.dumps({"Label": "x", "Umask": 63}))
    done = subprocess.run(["/usr/bin/plutil", "-extract", "Umask", "raw", str(path)], capture_output=True, text=True, check=True)
    assert int(done.stdout) == PRIVATE
