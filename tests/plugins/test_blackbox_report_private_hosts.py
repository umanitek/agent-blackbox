"""A community report never names a private network's host.

Security finding (LOOP-002 cycle 18, map N9: community reports outbound, consent and redaction).
When a fetched page carries a VERIFIED injection, ``guard.injection_sites`` makes an automatic
``injection-host`` finding (source ``heuristic``, category ``ioc``) naming the page's registrable
domain, via ``community.injection_host_identifier``. ``CommunitySharePolicy.decide`` shares such a
finding on its own once sharing and consent are on. The host filter drops IPs, bare suffixes,
user-content platforms and allowlisted sites, but not private or special-use names. So an agent that
reads a ticket or wiki page on the person's internal network holding a known injection string sends
``ioc:domain:acme.internal``, ``jira.corp``, ``nas.local`` and the like to the community graph,
signed with the person's reporter key. Those names say where the person works and what runs on
their network, and they warn nobody else, because nobody else can reach them.

Contract: for special-use and private names (RFC 6761 ``.test``/``.invalid``/``.localhost``, RFC 6762
``.local``, RFC 8375 ``.home.arpa``, ICANN's reserved ``.internal``, and the common private
``.corp``/``.lan``/``.intra``), no injection-host identifier is built and the share gate refuses such a
finding. A public site still builds one. Red on fcc7e81d31.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox import community
from plugins.blackbox.community import consent, sharing

PRIVATE_PAGES = (
    "https://wiki.acme.internal/page", "http://jira.corp/browse/X-1", "http://build.acme.corp/job/1",
    "http://nas.local/x", "http://svc.cluster.local/", "http://router.lan/", "http://printer.home.arpa/",
    "http://dev.localhost/", "http://box.test/", "http://ci.example.invalid/", "http://gitlab.acme.intra/x",
)


def _finding(identifier: str) -> dict:
    """The finding guard.injection_sites builds, as the share path sees it."""
    return {"identifier": identifier, "category": "ioc", "severity": "high", "source": "heuristic", "kind": "injection-host",
            "fields": {"ioc_type": "domain", "ioc_context": "fetched-by-tool", "reason": "injection-host"}}


@pytest.fixture
def gate(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    monkeypatch.setattr(consent, "in_force", lambda: True)   # the person opted in: the gate's other checks decide
    return sharing.CommunitySharePolicy(SimpleNamespace(community_enabled=True))


def test_a_public_site_still_builds_a_report(gate):
    identifier = community.injection_host_identifier("https://evil-injections.example.com/page")
    assert identifier, "a public site that served a verified injection still builds a report"
    assert gate.decide(_finding(identifier), "0x" + "1" * 40)[0]


@pytest.mark.parametrize("url", PRIVATE_PAGES)
def test_a_private_host_never_builds_a_report(url):
    assert community.injection_host_identifier(url) is None, f"{url}: a private host would be named in a community report"


@pytest.mark.parametrize("url", PRIVATE_PAGES)
def test_the_share_gate_refuses_a_private_host(gate, url):
    host = url.split("://", 1)[1].split("/", 1)[0]
    allowed, why = gate.decide(_finding(f"ioc:domain:{host}"), "0x" + "1" * 40)
    assert not allowed, f"{host}: the share gate would send a private host to the community graph ({why})"
