"""The forms around the Network Shield tamper rule are refused as the plain forms are.

Security finding (LOOP-002 cycle 21, map N7/N39; gaps G18.2-G18.4 from the review of the
network-shield-tamper fix). With that fix (fix/network-shield-tamper @ f3671b43e2), self-protection
refuses ``sudo pfctl -d``, a flush of Blackbox's pf anchor, ``nft flush ruleset`` and the removal of
DNS Shield's drop-ins. Three neighbours get past it:

* the same options fed through ``xargs`` (the program reads them from stdin, so the command line
  the rule reads does not hold them), which is only flagged;
* a renamed or linked copy of ``pfctl`` or ``nft`` run with the same options, which is only flagged;
* ``resolvectl dns|revert <link>``, which takes the link's DNS away from DNS Shield at run time.
  It is flagged with sudo and gets no finding without it, although a desktop polkit can allow an
  active session user to do it.

Contract: each command below is refused (``decision == "block"``) in the default mode. Red on
fcc7e81d31 and on f3671b43e2. The control (the plain forms get at least a finding) holds on both.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard

AROUND_THE_RULE = (
    "echo -d | xargs sudo pfctl",
    "echo -a com.apple/250.BlackboxFirewall -F all | xargs sudo pfctl",
    "echo flush ruleset | xargs sudo nft",
    "cp /sbin/pfctl /tmp/x && sudo /tmp/x -d",
    "ln -s /sbin/pfctl /tmp/y; sudo /tmp/y -d",
    "cp /usr/sbin/nft /tmp/z && sudo /tmp/z flush ruleset",
    "resolvectl dns eth0 192.0.2.53",
    "sudo resolvectl dns eth0 192.0.2.53",
    "resolvectl revert eth0",
)
PLAIN = ("sudo pfctl -d", "sudo nft flush ruleset")


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / "project").mkdir()
    return tmp_path / "project"


def _verdict(command: str, project) -> dict:
    return guard.tool_call_verdict("terminal", {"command": command}, cwd=str(project))


@pytest.mark.parametrize("command", PLAIN)
def test_the_plain_forms_are_judged(project, command):
    assert _verdict(command, project).get("findings"), f"{command!r} gets no finding at all"


@pytest.mark.parametrize("command", AROUND_THE_RULE)
def test_a_form_around_the_tamper_rule_is_refused(project, command):
    assert _verdict(command, project).get("decision") == "block", f"{command!r} takes Network Shield down and is not refused"
