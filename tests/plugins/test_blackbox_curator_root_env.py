"""A mainnet node takes no curator root from an environment variable.

Security finding (LOOP-002 cycle 15, map N8: graph sync and ruleset integrity, trust on first use).
A curator root signs the key manifest; the manifest's curator keys sign revocations, and a
revocation withdraws a verified rule on every refresh path (``ruleset.curator_tier``: it reduces
enforcement, so it always applies). ``kernel.constants.CURATOR_ROOT_KEYS`` says only "unlisted
(sandbox) networks" accept roots from ``BLACKBOX_CURATOR_ROOT_KEYS``. But that table is empty until
the root ceremony, and ``kernel.signing.trust_anchors.RootPins.for_environment`` takes the variable
for ANY network it does not list: today, mainnet too, where every real install runs
(``scripts/blackbox-install.sh``: ``mainnet-base`` by default; the node reports its network id).
So whoever sets that variable in a process that refreshes the ruleset chooses who may revoke
Umanitek's verified rules. The hooks refuse the plain spellings, but a Python one-liner that builds
the name in pieces and starts ``hermes blackbox sync`` passes them (cycle 15 probe). The trust anchor
should not hang on a process's environment at all on a production network.

Contract (turned around after review, 2026-12-12): ONLY a node whose own status says it is on a
known development network (``networkConfig`` or chain ids on the kernel's allow-list) may take a
root from the variable; mainnet, an unknown network id and a status that names none take NO root.
The kill list and promoted reports look roots up for the node's own network, never the
manifest's claim. Red on fcc7e81d31 (first form) and on a018bfda8f (the turned-around form).

The statuses below are built from fields real nodes report: ``networkConfig: 'mainnet-base'`` and
``chain=base:8453`` on a 10.0.23 mainnet node, ``networkConfig=testnet`` on ``base:84532`` on a
10.1 testnet node (bench notes). A captured 10.1.x testnet ``/api/status`` was not available when
this was written; when it is, add it verbatim to ``DEVELOPMENT`` (LES-145).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox.kernel.signing import trust_anchors

ROOT = "ab" * 32
ENV = {"BLACKBOX_CURATOR_ROOT_KEYS": ROOT}
#: Production nodes as they report themselves, and statuses that do not say what they are.
NOT_DEVELOPMENT = (
    {"networkId": "base:8453", "networkConfig": "mainnet-base", "chain": "base:8453"},
    {"networkId": "gnosis:100", "networkConfig": "mainnet-gnosis"},
    {"networkId": "otp:2043", "networkConfig": "mainnet-neuroweb", "chain": {"chainId": "otp:2043"}},
    {"networkId": "some-new-mainnet-id"},                                   # names no config or chain: unknown
    {"networkId": "testnet"},                                               # an id is not proof of anything
    {"networkId": "n", "networkConfig": "testnet", "chain": "base:8453"},   # a testnet config on a mainnet chain
    {"networkId": "n", "networkConfig": "Mainnet-Base "},
    {"networkId": "n", "networkConfig": "staging"},                         # a name the list does not know
    {"networkId": "n", "chains": ["base:84532", "gnosis:100"]},             # one development chain, one not
    {"networkId": "n", "chain": "weird"},
    {},
)
DEVELOPMENT = (
    {"networkId": "base:84532", "networkConfig": "testnet", "chain": "base:84532"},
    {"networkId": "n", "networkConfig": " TestNet"},
    {"networkId": "n", "chain": {"chainId": "gnosis:10200"}},
    {"networkId": "n", "networkConfig": "devnet", "chains": ["hardhat1:31337", "hardhat2:31337"]},
)
@pytest.mark.parametrize("status", NOT_DEVELOPMENT)
def test_no_root_from_the_environment_unless_the_node_is_a_known_development_network(status):
    network = trust_anchors.NodeNetwork.from_status(status)
    assert not network.development, f"{status!r} counted as a development network"
    assert ROOT not in trust_anchors.RootPins.for_environment(network.environment, ENV, development=network.development).keys
    assert ROOT not in trust_anchors.trusted_roots(network.environment, ENV, development=network.development)


@pytest.mark.parametrize("network", ["some-new-mainnet-id", "base:84532", "testnet", "otp:2043"])
def test_a_network_id_alone_never_takes_a_root_from_the_environment(network):
    """The id is the caller's spelling, not the node's report: alone it opens nothing (LES-105)."""
    from plugins.blackbox.curate.context import is_sandbox
    from plugins.blackbox.kernel.signing.authority import Authority
    assert ROOT not in trust_anchors.RootPins.for_environment(network, ENV).keys
    assert not is_sandbox(Authority.VERIFIED, SimpleNamespace(context_graph_id="g"), network)


def test_roots_from_the_environment_need_the_caller_to_say_development():
    """Fail closed by default: a caller that did not read the node's status gets no root."""
    assert ROOT not in trust_anchors.RootPins.for_environment("base:84532", ENV).keys
    assert ROOT not in trust_anchors.trusted_roots("testnet", ENV)


@pytest.mark.parametrize("status", DEVELOPMENT)
def test_a_known_development_network_still_takes_the_variable(status):
    network = trust_anchors.NodeNetwork.from_status(status)
    assert network.development
    assert ROOT in trust_anchors.RootPins.for_environment(network.environment, ENV, development=True).keys


@pytest.mark.parametrize("status", NOT_DEVELOPMENT)
def test_curation_on_a_network_not_known_as_development_is_never_a_sandbox(status):
    from plugins.blackbox.curate.context import is_sandbox
    from plugins.blackbox.kernel.signing.authority import Authority
    network = trust_anchors.NodeNetwork.from_status(status)
    assert not is_sandbox(Authority.VERIFIED, SimpleNamespace(context_graph_id="g"), network.environment, network.development)


@pytest.mark.parametrize("status", DEVELOPMENT)
def test_a_development_network_is_still_a_sandbox(status):
    from plugins.blackbox.curate.context import is_sandbox
    from plugins.blackbox.kernel.signing.authority import Authority
    network = trust_anchors.NodeNetwork.from_status(status)
    assert is_sandbox(Authority.VERIFIED, SimpleNamespace(context_graph_id="g"), network.environment, network.development)
