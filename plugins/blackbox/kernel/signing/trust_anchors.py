"""Trust anchors — which root keys this node trusts, per authority.

A root key signs one thing: the key manifest that names the curator keys
(:mod:`.key_manifest`). This module answers "which roots may do that here".
There are two authorities (:mod:`.authority`) and their roots are NEVER
interchangeable:

* VERIFIED roots are pinned per NETWORK and bound to a ROOT EPOCH
  (``constants.CURATOR_ROOT_KEYS``, read as :class:`RootPins`): a pinned root
  may sign manifests of its own epoch only. A pinned root that signs another
  epoch is still recognised, but its manifest can only freeze readers, never
  become the list they act on (``key_manifest.ManifestVerdict.freeze_only``) —
  so a root can never sign ahead into another epoch's rotation.
* COMMUNITY roots are pinned per COMMUNITY GRAPH (:data:`COMMUNITY_ROOT_KEYS`):
  a community root is trusted for the one graph it is pinned to and nothing
  else. A graph's entry lists its root and its pre-agreed backup root, so a
  lost or exposed root is replaced by a manifest, not by an emergency release.

Only a DEVELOPMENT network may take verified roots from the environment
(``BLACKBOX_CURATOR_ROOT_KEYS``), and only an unpinned one: the node's own report
says which (:class:`NodeNetwork`, from ``GET /api/status``: its ``networkConfig``
or chain ids on the allow-list :data:`DEVELOPMENT_CONFIGS` /
:data:`DEVELOPMENT_CHAIN_IDS`). Anything else — mainnet, a network the list does
not know, a status that names none — takes NO root from the environment, so
until the root ceremony pins one there is no root and no curator statement
counts (fail closed). WHY (LOOP-002 cycle 15, the review): a list of
production NAMES let an id the list did not know read the variable; an
allow-list of what is known to be development cannot. An unpinned community
graph may take ``BLACKBOX_COMMUNITY_ROOT_KEYS``. A root is deliberately NOT a config-file
setting, so a config edit can never move trust: pointing the config at another
graph selects that graph's pin, or no root at all.

Usage::

    from ..kernel.signing import trust_anchors
    pins = trust_anchors.RootPins.for_environment(environment)   # verified authority, by network id
    pins.may_sign(root_hex, root_epoch)                  # False: a wrong-epoch root (freeze only)
    trust_anchors.trusted_roots(environment)             # the same roots as a plain key set
    trust_anchors.community_roots(community_graph_id)    # community authority, by graph id
    trust_anchors.community_root_pinned(graph_id)        # True: the env variable is ignored
    network = trust_anchors.NodeNetwork.from_status(status)   # the node's network id + development?
    trust_anchors.RootPins.for_environment(network.environment, development=network.development)
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional

from .. import constants, threat_ids

_ROOT_ENV = "BLACKBOX_CURATOR_ROOT_KEYS"
_COMMUNITY_ROOT_ENV = "BLACKBOX_COMMUNITY_ROOT_KEYS"

#: The node's ``networkConfig`` values that are development networks (DKG V10: ``testnet`` is
#: Base Sepolia, observed on a 10.1 testnet node; ``devnet`` / ``local`` are the node's own
#: development configs). Compared trimmed and lower-cased. Mainnet configs (``mainnet-base`` …)
#: are deliberately absent: what is not listed takes no root from the environment.
DEVELOPMENT_CONFIGS: frozenset[str] = frozenset({"testnet", "devnet", "development", "local"})
#: Development chain ids (``<chain>:<EVM chain id>``): Base Sepolia, Gnosis Chiado, NeuroWeb
#: testnet, a local Hardhat chain.
DEVELOPMENT_CHAIN_IDS: frozenset[str] = frozenset({"base:84532", "gnosis:10200", "otp:20430", "hardhat:31337",
                                                   "hardhat1:31337", "hardhat2:31337"})
_CHAIN_ID = re.compile(r"^[a-z0-9]+:\d+$")


@dataclass(frozen=True)
class NodeNetwork:
    """The network the node says it is on: ``environment`` — its DKG network id, the signing
    environment ("" when unknown; THE one definition, ``community.network_environment`` reads it);
    ``development`` — True only when its ``networkConfig`` or chain ids are on the development
    allow-list and it names no other chain (unknown = False).

    Pattern: Value Object, built with :meth:`from_status`."""

    environment: str = ""
    development: bool = False

    @classmethod
    def from_status(cls, status: Optional[Mapping[str, object]]) -> NodeNetwork:
        status = status or {}
        config = str(status.get("networkConfig") or "").strip().lower()
        chains = _chain_ids(status)
        # Every chain named must be a development one, and a config, when given, must be on the list:
        # a config the list does not know (mainnet-base, a new name) is never development.
        known = config in DEVELOPMENT_CONFIGS if config else bool(chains)
        development = known and chains <= DEVELOPMENT_CHAIN_IDS
        return cls(str(status.get("networkId") or ""), development)


def _chain_ids(status: Mapping[str, object]) -> frozenset[str]:
    """The chain ids a status names (``chain`` as text or ``{id|chainId|name}``, and ``chains``),
    lower-cased; a value that is not a ``<chain>:<id>`` counts as an unknown chain."""
    found: list[object] = [status.get("chain")]
    chains = status.get("chains")
    found += list(chains) if isinstance(chains, (list, tuple)) else [chains]
    ids: set[str] = set()
    for value in found:
        if isinstance(value, Mapping):
            value = value.get("chainId") or value.get("id") or value.get("name")
        if value is None or value is False or value is True or value == "":
            continue
        text = str(value).strip().lower()
        ids.add(text if _CHAIN_ID.match(text) else f"unknown:{text}")
    return frozenset(ids)


#: Community roots pinned per community graph id: ``{graph id: (root, backup root)}``.
#: Empty: a community authority speaks only in a community graph of its own, and
#: since 2026-10-16 there is one graph, the verified one (readers trust no
#: community root at all — ``community.trust``).
COMMUNITY_ROOT_KEYS: Mapping[str, tuple[str, ...]] = {}


def _keys(values: Iterable[str]) -> frozenset[str]:
    """Well-formed keys only (64 lower-case hex); malformed ones are ignored."""
    return frozenset(k.strip().lower() for k in values if threat_ids.is_hex64(k.strip().lower()))


@dataclass(frozen=True)
class RootPins:
    """The root keys trusted to sign key manifests, and at which root epochs.

    ``by_epoch`` — the PINNED roots: ``((root_epoch, root keys), ...)``, sorted by
    epoch; a pinned root may sign its own epoch(s) only. ``any_epoch`` — roots
    with no epoch binding: the environment override on an UNPINNED (sandbox)
    network, and community roots. A network with pins never has ``any_epoch``
    roots, so the environment cannot add a root to it.

    Pattern: Value Object. Build with :meth:`for_environment` (verified
    authority) or :meth:`unbound` (a plain key set); ask :meth:`may_sign`.
    """

    by_epoch: tuple[tuple[int, frozenset[str]], ...] = ()
    any_epoch: frozenset[str] = frozenset()

    @classmethod
    def for_environment(cls, environment: str, env: Mapping[str, str] = os.environ, *,
                        development: bool = False) -> RootPins:
        """The verified-authority roots of *environment* (a DKG network id): its
        pins from ``constants.CURATOR_ROOT_KEYS``; else, only when the caller read the
        node's status and it is a *development* network (:class:`NodeNetwork`), the
        ``BLACKBOX_CURATOR_ROOT_KEYS`` variable, valid at any epoch; else none."""
        pinned = constants.CURATOR_ROOT_KEYS.get(environment)
        if pinned:   # a LISTED network never takes the variable — not even when its pins are malformed (fail closed)
            return cls(by_epoch=tuple(sorted((int(epoch), _keys(keys)) for epoch, keys in pinned.items() if _keys(keys))))
        if not development:   # mainnet, or a network not known to be development: no root until the ceremony
            return cls()
        return cls.unbound(env.get(_ROOT_ENV, "").split(","))

    @classmethod
    def unbound(cls, keys: Iterable[str]) -> RootPins:
        """Roots that may sign at any epoch (malformed keys are ignored)."""
        return cls(any_epoch=_keys(keys))

    @property
    def keys(self) -> frozenset[str]:
        """Every trusted root, whatever its epoch."""
        return self.any_epoch.union(*(keys for _, keys in self.by_epoch))

    @property
    def pinned(self) -> bool:
        """True when the roots are epoch-bound pins (the environment is ignored)."""
        return bool(self.by_epoch)

    def may_sign(self, key: str, root_epoch: int) -> bool:
        """True when *key* is trusted to sign a manifest at *root_epoch*."""
        key = key.lower()
        return key in self.any_epoch or any(key in keys for epoch, keys in self.by_epoch if epoch == root_epoch)

    def __bool__(self) -> bool:
        return bool(self.keys)


def environment_roots_allowed(environment: str, development: bool) -> bool:
    """True when *environment* may take verified roots from ``BLACKBOX_CURATOR_ROOT_KEYS``: a
    *development* network (:attr:`NodeNetwork.development`) with no pins. THE one answer to "is this
    a sandbox"."""
    return development and not constants.CURATOR_ROOT_KEYS.get(environment)


def trusted_roots(environment: str, env: Mapping[str, str] = os.environ, *, development: bool = False) -> frozenset[str]:
    """The curator root keys *environment* trusts, as a plain set (every epoch):
    for membership checks only. Verifying a manifest needs the epochs —
    use :meth:`RootPins.for_environment`."""
    return RootPins.for_environment(environment, env, development=development).keys


def community_root_pinned(graph_id: str) -> bool:
    """True when *graph_id* has pinned community roots (the environment is then ignored)."""
    return bool(COMMUNITY_ROOT_KEYS.get(graph_id))


def community_roots(graph_id: str, env: Mapping[str, str] = os.environ) -> frozenset[str]:
    """The community root keys trusted for the community graph *graph_id*: the
    pinned ones, else (unpinned graphs only) those in
    ``BLACKBOX_COMMUNITY_ROOT_KEYS``. No graph id, no root."""
    if not graph_id:
        return frozenset()
    pinned = COMMUNITY_ROOT_KEYS.get(graph_id)
    if pinned:
        return _keys(pinned)
    return _keys(env.get(_COMMUNITY_ROOT_ENV, "").split(","))
