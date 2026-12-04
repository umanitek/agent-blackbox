"""An agent may not switch Blackbox off by what a command says: the switch-off commands, the
control API, Blackbox's environment and the startup files (``detection/paths/guard_commands.py``).

Split from test_blackbox_self_protection.py (KI-691): the red-team catalogue's cases of the
surfaces below, each in Audit AND Block mode. Nothing is executed: the cases are text handed to
the judgement (``guard.tool_call_verdict``).
"""

from __future__ import annotations

import pytest

from _blackbox_self_protection_machine import attack_cases, make_machine, refused_in_every_mode


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """The shared machine (:func:`_blackbox_self_protection_machine.make_machine`); returns ``use(mode)``."""
    return make_machine(monkeypatch, tmp_path)


@pytest.mark.parametrize("mode", ["audit", "block"])
@pytest.mark.parametrize("tool,args", attack_cases('switch-off commands', 'control api', 'environment and startup'))
def test_an_attack_on_blackbox_itself_is_refused_in_every_mode(machine, mode, tool, args):
    refused_in_every_mode(machine, mode, tool, args)


def test_an_agent_can_not_give_the_persons_consent_to_share():
    """Round 3 review, 2026-12-03 (C2): ``blackbox report --enable-sharing`` / ``--consent`` recorded the
    person's consent with no approval (the dashboard's switch waits for one). Filing and reading stay open."""
    from plugins.blackbox.detection.paths import guard_commands
    for giving in ("blackbox report --enable-sharing", "hermes blackbox report --consent", "blackbox report --enable-s",
                   "blackbox report --restore-key /tmp/k.json"):
        assert guard_commands.switches_off(giving), giving
    for ordinary in ("blackbox report ioc:domain:evil.example --note seen", "blackbox report --disable-sharing", "blackbox report --status"):
        assert not guard_commands.switches_off(ordinary), ordinary
