"""An address in someone's own network is never a threat rule, in either graph format (FIX-0544).

Read on the dev node's copy of the verified graph (2026-11-29): the July import holds IP records
for 192.168.54.1, 0.0.0.0, the cloud metadata addresses 169.254.169.254 and 169.254.170.2, and
three addresses in 100.64.0.0/10 (carrier and VPN space); the live feed holds two IPv6 link-local
endpoints and one malformed endpoint. Each became a rule that could flag or block a person's own
router, VPN or cloud machine in a tool call (Network Shield's firewall already acted only on public
addresses, FIX-0222). Now a malformed or own-network ``ip`` / ``endpoint`` value never becomes a
rule (``threat_ids.is_rule_value``), and Network Shield's list applies the same rule.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import constants
from plugins.blackbox.ruleset import row_adapters
from plugins.blackbox.ruleset.live import network_lists
from plugins.blackbox.ruleset.live.scope import VerifiedScope

OWN = [("ip", "192.168.54.1"), ("ip", "0.0.0.0"), ("ip", "169.254.169.254"), ("ip", "100.110.56.1"),
       ("ip", "::ffff:10.0.0.1"), ("endpoint", "[fe80::2c33:349f:8bec:ffa9]:49172"),
       ("endpoint", "127.0.0.1:8080"), ("endpoint", "182.86.133:8880"),
       # The July import also files 169.254.169.254 as a DOMAIN (seen on the dev node, 2026-11-29: the
       # upgraded engine still flagged it, as ioc:domain:...): an address filed as a domain is judged as one.
       ("domain", "169.254.169.254"), ("domain", "192.168.54.1")]
PUBLIC = [("ip", "45.130.148.102"), ("endpoint", "217.160.162.198:443"), ("ip", "2a00:1450:4001:80b::200e"),
          ("domain", "45.130.148.102"), ("domain", "evil.example")]


def _lit(value):
    return {"type": "literal", "value": value}


def _d_row(ioc_type, value):
    return {"threat": {"type": "uri", "value": f"urn:defender:ioc:{value}"}, "rdfType": {"type": "uri", "value": "urn:defender:IocSignal"},
            "category": _lit(ioc_type), "iocValue": _lit(value)}


def _bb_row(ioc_type, value):
    return {"threat": {"type": "uri", "value": f"urn:observation:{value}"}, "rdfType": {"type": "uri", "value": constants.SOURCE_OBSERVATION_TYPE_IRI},
            "canonicalType": _lit(ioc_type), "normalizedValue": _lit(value), "lifecycleStatus": _lit("active")}


@pytest.mark.parametrize("make_row", [_d_row, _bb_row], ids=["d", "bb"])
@pytest.mark.parametrize("ioc_type,value", OWN)
def test_an_own_network_or_malformed_address_never_becomes_a_rule(make_row, ioc_type, value):
    if make_row is _d_row and ioc_type == "endpoint":
        pytest.skip("the July format has no endpoint type")
    assert row_adapters._row_to_rule(make_row(ioc_type, value)) is None


@pytest.mark.parametrize("make_row", [_d_row, _bb_row], ids=["d", "bb"])
@pytest.mark.parametrize("ioc_type,value", PUBLIC)
def test_a_public_address_still_becomes_a_rule(make_row, ioc_type, value):
    if make_row is _d_row and ioc_type == "endpoint":
        pytest.skip("the July format has no endpoint type")
    mapped = row_adapters._row_to_rule(make_row(ioc_type, value))
    assert mapped is not None and mapped[0] == "ioc"


def test_network_shield_never_enforces_an_own_network_address():
    graph = "did:dkg:context-graph:0xabc/agent-blackbox-vm/_verifiable_memory/asset-1"
    values = ("192.168.54.1", "169.254.169.254", "100.110.56.1", "45.130.148.102")
    assets = {graph: network_lists.Rows(values, bytes([network_lists.IP_KIND] * 4),
                                        b"".join(network_lists.subject_digest(f"urn:t:{n}") for n in range(4)))}
    scope = VerifiedScope(context_graph_id="0xabc/agent-blackbox-vm", store_url="http://127.0.0.1:7879",
                          assertion_graphs=frozenset({graph}))
    assert network_lists.indicators_from(assets, scope).ips == frozenset({"45.130.148.102"})
