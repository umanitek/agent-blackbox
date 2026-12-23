"""The one list of private and special-use hosts (``kernel.threat_ids.private_hosts``) and the share
gate reading it for every domain, url, endpoint and ip report.

Security finding N9 (LOOP-002 cycle 18): a community report could name a host on the person's own
network. ``test_blackbox_report_private_hosts.py`` covers the injection-host path; this file covers
the list and the other report types. Red on 44da5c387b (no list, and the gate shares them).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox.community import consent, sharing
from plugins.blackbox.kernel import threat_ids

PRIVATE = ("nas", "intranet", "acme.internal", "jira.corp", "svc.cluster.local", "router.lan", "printer.home.arpa",
           "dev.localhost", "box.test", "ci.example.invalid", "gitlab.acme.intra", "host.localdomain", "Wiki.Acme.Internal.")
PUBLIC = ("evil.example.com", "bad-1.example", "internal.evil.com", "corp-phish.net", "local.example.org")


@pytest.mark.parametrize("host", PRIVATE)
def test_a_private_or_special_use_name_is_private(host):
    assert threat_ids.is_private_name(host)


@pytest.mark.parametrize("host", PUBLIC)
def test_a_public_name_is_not(host):
    assert not threat_ids.is_private_name(host)


@pytest.mark.parametrize(("ioc_type", "value"), [
    ("url", "http://nas.local/x"), ("url", "https://10.0.0.5/admin"), ("url", "http://[fd00::1]/"),
    ("url", "http://intranet/"), ("endpoint", "192.168.1.10:8443"), ("ip", "172.16.4.4"), ("domain", "jira.corp")])
def test_private_hosts_of_every_report_type(ioc_type, value):
    assert threat_ids.names_private_host(ioc_type, value)


@pytest.mark.parametrize(("ioc_type", "value"), [
    ("url", "https://evil.example.com/drop"), ("endpoint", "203.0.113.7:443"), ("ip", "198.51.100.9"),
    ("domain", "evil.example.com"), ("hash", "a" * 64)])
def test_public_hosts_and_other_types_are_not_private(ioc_type, value):
    assert not threat_ids.names_private_host(ioc_type, value)


@pytest.fixture
def gate(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    monkeypatch.setattr(consent, "in_force", lambda: True)
    return sharing.CommunitySharePolicy(SimpleNamespace(community_enabled=True))


def _finding(ioc_type: str, value: str) -> dict:
    return {"identifier": threat_ids.ioc_identifier(ioc_type, value), "category": "ioc", "severity": "high",
            "source": "heuristic", "fields": {"ioc_type": ioc_type, "ioc_context": "fetched-by-tool"}}


@pytest.mark.parametrize(("ioc_type", "value"), [
    ("url", "http://build.acme.corp/job/1"), ("url", "https://192.168.1.1/login"), ("endpoint", "10.1.2.3:22"),
    ("ip", "10.9.9.9"), ("domain", "nas.local")])
def test_the_share_gate_refuses_every_report_naming_the_persons_network(gate, ioc_type, value):
    allowed, why = gate.decide(_finding(ioc_type, value), "0x" + "1" * 40)
    assert not allowed and "own network" in why


@pytest.mark.parametrize(("ioc_type", "value"), [("url", "https://evil.example.com/drop"), ("endpoint", "203.0.113.7:443")])
def test_the_share_gate_still_shares_a_public_host(gate, ioc_type, value):
    assert gate.decide(_finding(ioc_type, value), "0x" + "1" * 40)[0]
