"""Listing a local port waits for the person whatever the local-ports mode is (BB-340).

local-ports starts on ALLOW, and while the agent's internet is limited (the macOS default) an agent reaches
only the ports the person listed. So listing a port opens that service to agents and must be held for the
person's yes — not only when the permission is on "block". The judge used to flag a gained port only while
the mode was BLOCK, so a port added on the default "allow" went straight through (red on 59837c0dca).
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox.permissions import Mode, Rule, Settings, judge


def _with(mode: Mode, *ports: int) -> Settings:
    return Settings(rules=(Rule("local-ports", mode, ports=tuple(ports)),))


def test_a_port_listed_while_local_ports_is_allow_waits_for_the_person():
    """THE FIX: adding a reachable port while local-ports is ALLOW (its default) is a loosening."""
    reasons = judge.loosened(_with(Mode.ALLOW, 5432), _with(Mode.ALLOW, 5432, 3000))
    assert any("reach port 3000" in reason for reason in reasons), reasons


def test_a_port_listed_while_local_ports_is_block_still_waits_for_the_person():
    """The pre-existing case still holds: a gained port while blocked is a loosening."""
    reasons = judge.loosened(_with(Mode.BLOCK, 5432), _with(Mode.BLOCK, 5432, 3000))
    assert any("reach port 3000" in reason for reason in reasons), reasons


def test_removing_a_listed_port_is_not_a_loosening():
    """Taking a port off the reachable list tightens, so it is not held (whatever the mode)."""
    assert judge.loosened(_with(Mode.ALLOW, 5432, 3000), _with(Mode.ALLOW, 5432)) == []
    assert judge.loosened(_with(Mode.BLOCK, 5432, 3000), _with(Mode.BLOCK, 5432)) == []
