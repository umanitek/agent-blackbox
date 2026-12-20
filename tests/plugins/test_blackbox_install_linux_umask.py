"""Blackbox's Linux systemd services make files private by default: UMask=0077 (LOOP-003 G19.3 /
G25.3, the Linux twin of macOS's Umask 077 LaunchAgents in test_blackbox_install_macos_umask.py).
Without it a service runs under systemd's 0022, so every file it makes without an explicit mode
(logs, the node's store, the dashboard's audit trail) is readable by every account on the machine.
The modes a program sets itself are their owners'; this is the floor beneath them. Only where a
service's files are read by its own user alone: a root-run dashboard (a system unit) writes files in
the person's Blackbox home that the person's hooks read, and the curator's files are read by the
separate key console user, so those keep systemd's default (review of the UMask change). The root helper's
own unit is written by the helper (its Rust test in platform/linux/install.rs covers it).
"""

from __future__ import annotations

import re

import pytest

from tests.plugins.test_blackbox_installer_boot import _register_boot_service, _register_dashboard_as_a_user, _src

PRIVATE = "UMask=0077"


def test_the_node_service_runs_with_a_private_umask(tmp_path):
    _register_boot_service(tmp_path, "Linux")
    unit = (tmp_path / ".config" / "systemd" / "user" / "blackbox-dkg.service").read_text(encoding="utf-8")
    assert PRIVATE in unit.split("[Service]", 1)[1].split("[Install]", 1)[0]


@pytest.mark.live_system_guard_bypass   # systemctl is a stub that records its arguments
def test_the_persons_dashboard_service_runs_with_a_private_umask(tmp_path):
    result, _calls = _register_dashboard_as_a_user(tmp_path)
    unit = (tmp_path / ".config" / "systemd" / "user" / "blackbox-dashboard.service").read_text(encoding="utf-8")
    assert PRIVATE in unit.split("[Service]", 1)[1].split("[Install]", 1)[0], result.stdout + result.stderr


#: Services whose files another user reads, so they keep systemd's default umask (named, LES-207).
SHARED_FILES = ("blackbox curate run", "blackbox curate watch")


def test_every_systemd_service_the_installer_writes_runs_with_a_private_umask():
    """Completeness within the scope it names (LES-207): every ``[Service]`` section in the
    installer but the named :data:`SHARED_FILES` ones, and every hardening block the store read
    front's unit takes (system and user). The dashboard's is a variable set for its user unit only."""
    sections = [part.split("[Install]", 1)[0] for part in _src().split("[Service]")[1:]]
    assert len(sections) >= 7, "node, dashboard, read front, curator, curate watch, lab tunnel, key console"
    shared = [section for section in sections if any(name in section for name in SHARED_FILES)]
    assert len(shared) == len(SHARED_FILES)
    for section in sections:
        if section not in shared:
            assert PRIVATE in section or "$hardening" in section or "$private_umask" in section, section[:300]
    blocks = re.findall(r'hardening="([^"]*)"', _src())
    assert len(blocks) >= 2, "the read front's system and user hardening"
    for block in blocks:
        assert PRIVATE in block, block


def test_a_root_run_dashboard_keeps_the_default_umask():
    """Review: a system unit runs the dashboard as root, writing files in the person's Blackbox home
    that the person's hooks must read; the private umask is set only with the user unit."""
    body = _src().split("register_dashboard_service() {", 1)[1].split("DASHUNIT", 1)[0]
    user_branch = body.split('unit="$HOME/.config/systemd/user/blackbox-dashboard.service"', 1)[1].split("fi", 1)[0]
    assert 'private_umask="UMask=0077"' in user_branch
    assert body.count('private_umask="UMask=0077"') == 1 and 'local private_umask=""' in body
