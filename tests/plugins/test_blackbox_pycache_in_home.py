"""Blackbox's own Python processes keep their bytecode in Blackbox's home (FIX-0592).

After an uninstall ``~/.cache/hermes-pycache`` remained: Hermes's launcher writes bytecode there
whenever ``PYTHONPYCACHEPREFIX`` is unset, and the cache is shared with any Hermes the person runs,
so uninstall can not delete it. Setup's environment and every service that runs Blackbox's Python
now name a folder inside Blackbox's home, which uninstall deletes.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import setup
from tests.plugins.test_blackbox_installer_dashboard_supervisor import Machine

# The service step runs against Machine's stub systemctl/launchctl in a temp HOME; the live-system
# guard only sees the installer's text inside the script.
pytestmark = pytest.mark.live_system_guard_bypass


def test_setup_runs_the_installer_with_the_cache_in_blackboxs_home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    assert setup.setup_environment(base={})["PYTHONPYCACHEPREFIX"] == str(tmp_path / "bb" / setup.PYCACHE_FOLDER)


def test_the_dashboard_service_keeps_its_bytecode_in_blackboxs_home(tmp_path):
    for system, path in (("Linux", ".config/systemd/user/blackbox-dashboard.service"),
                         ("Darwin", "Library/LaunchAgents/ai.umanitek.blackbox-dashboard.plist")):
        home = tmp_path / system
        home.mkdir()
        machine = Machine(home, system=system)
        assert machine.run("register_dashboard_service").returncode == 0
        written = (home / path).read_text(encoding="utf-8")
        assert "PYTHONPYCACHEPREFIX" in written and f"{home}/.hermes/blackbox/{setup.PYCACHE_FOLDER}" in written
