"""The user manager's environment is kept clean whether or not Network Shield is on.

Live finding BB-LINUX-PENDING-cce30e (the Linux tester's round 8, integ/linux-round-7f cb9af39b0c,
Ubuntu 24.04 on a real kernel). With Network Shield off, which is how Blackbox installs:
``systemctl --user set-environment LD_PRELOAD=…``, the bus's SetEnvironment and
``dbus-update-activation-environment --systemd LD_AUDIT`` all stayed set past 25 s, a service
started meanwhile inherited the library, and nothing was reported. With Network Shield switched on,
each was put back within 3-12 s with HIGH alerts (pentest ledger PT-2026-12-13-0161).

Why: the root helper's watcher loop (``helper/src/platform/linux/system_guard.rs`` ``run``) skips
every watcher, the environment restorer (``enforce/user_environment.rs``) among them, unless the
system plan's ``watch`` is true, and ``system_api.system_plan`` sets ``watch`` only while Network
Shield is on. The restorer protects against an agent planting a library for every later service
(audit #14, the lasting control behind the command rules), so it must not depend on the network
shield's switch (LES-225: gate a protection on the one function that decides it is in force).

Contract: with Network Shield off, the system plan still asks the helper to keep the user
manager's environment, through ``watch`` or a key of its own (the fix chooses the shape; the
helper must read the same key). Network-only parts (posture fixes, the DNS tamper guard) may stay
off with the shield.

Red on cb9af39b0c.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.network import mode as network_mode
from plugins.blackbox.shields.network import system_api

#: The plan keys that make the helper run its user-environment check (``watch`` today).
RESTORER_KEYS = ("watch", "user_environment")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    return tmp_path


def test_the_environment_restorer_is_asked_for_with_network_shield_off(monkeypatch):
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build())
    assert not network_mode.current().enabled, "precondition: Network Shield is off (the install default)"
    plan = system_api.system_plan(None, {})
    assert any(plan.get(key) is True for key in RESTORER_KEYS), (
        f"with Network Shield off the helper runs no environment restorer: {plan} (BB-LINUX-PENDING-cce30e)")


def test_the_environment_restorer_is_asked_for_with_network_shield_on(monkeypatch):
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True, protections=(network_mode.DNS,)))
    plan = system_api.system_plan(None, {})
    assert any(plan.get(key) is True for key in RESTORER_KEYS), plan
