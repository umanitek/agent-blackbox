"""The per-agent network rules a Linux policy asks of the root helper (design "Linux deep layers"
§1.3, build step 17): Linux's sandbox can not refuse a TCP connect by port from inside an
unprivileged launcher, so the helper's nftables table refuses it for each agent's cgroup scope —
ssh back into this computer always (the never-list), Docker's TCP ports while ``docker`` is
refused, every local port but the listed ones, DNS and the dashboard's while ``local-ports`` is
blocked, and the node's store ports always once the read front is in service ([`store_ports_closed`]).
The helper learns them from File Shield's watch plan (``agents``), keyed by each policy's digest
(the scope's name carries it).

Usage::

    network_rules(policy_text)   # NetworkRules(digest="0123…", local_ports=True, allow=(5432,), docker_tcp=True,
                                 #              store_ports=(7879,), egress_port=47800)

N3: a policy whose internet is limited names its egress proxy port (``egress-port N``) or says
``internet closed`` (no port was free): the helper then refuses that agent everything off this
computer and the local resolver, so it reaches the internet only through its own proxy.

What it does NOT close (the same class as macOS's limit): a relay this agent may reach on this
computer — a local proxy, Tor, an ``ssh -D`` tunnel, any service listening locally while
``local-ports`` is allowed, and Docker's socket while ``docker`` is allowed (a container has its
own network). Block ``local-ports`` and ``docker`` too for an agent that must not reach the internet
any other way. Without the root helper's rules in force (no helper, or not in time) a confined
agent starts in an empty network namespace instead: no internet at all (the launcher's
``egress_env::confinement``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from ......kernel import constants, store

#: How many digest characters a scope's name carries (the launcher's ``scope::DIGEST_CHARS``).
SCOPE_DIGEST_CHARS = 12


@dataclass(frozen=True)
class NetworkRules:
    """What one policy refuses on the network: ``local_ports`` (every local TCP port but ``allow``),
    ``docker_tcp`` (Docker's TCP ports), ``store_ports`` (the node's writable store,
    :func:`store_ports_closed`). ssh back into this computer is refused for every agent."""

    digest: str
    local_ports: bool = False
    allow: tuple[int, ...] = ()
    docker_tcp: bool = False
    store_ports: tuple[int, ...] = ()
    egress_port: int = 0
    internet_closed: bool = False

    def plan(self) -> dict[str, object]:
        """The watch plan's entry (JSON) for the helper."""
        return {"digest": self.digest[:SCOPE_DIGEST_CHARS], "local_ports": self.local_ports, "allow": list(self.allow),
                "docker_tcp": self.docker_tcp, "store_ports": list(self.store_ports), "egress_port": self.egress_port,
                "internet_closed": self.internet_closed}


def store_ports_closed(ends: Optional[store.StoreEndpoints] = None) -> tuple[int, ...]:
    """The node's writable-store ports every sandboxed agent is refused (DEC-140, BB-039), read from
    the ONE definition every layer reads (:func:`kernel.store.store_endpoints`, LES-137; *ends* is
    read when not given): the store takes SPARQL updates with no authentication, and its SERVICE
    feature can not be switched off (DEC-161), so reaching it is the boundary. No local-ports entry
    reopens them: the helper refuses them before any other rule.

    () ONLY on a machine with no front at all: no install mark and no record. WHY (unlike macOS,
    which closes them always): on Linux the hooks run inside the agent's own cgroup scope, so the
    helper's refusal reaches them too, and on such a machine their verified-graph lookup asks the
    store itself (DEC-141) — closing it would blind every lookup. Closed whenever a front is in
    service, OR expected (its install mark is there), OR its record is there but not believed (a
    link, writable by others, a wrong port): readers then get NO endpoint at all, never the store
    (``reader_endpoint``), so an open port would serve only the agent. WHY not "only while in
    service" (security finding, Linux store ports reopen): a spoilt or missing record reopened the
    unauthenticated store to every sandboxed agent within one plan poll (fail closed, LES-159)."""
    ends = ends or store.store_endpoints()
    record = constants.blackbox_home() / store.READ_FRONT_RECORD
    no_front_at_all = ends.front_port is None and not store.front_expected() and not os.path.lexists(record)
    return () if no_front_at_all else tuple(sorted(set(ends.store_ports)))


def _digest(line: str) -> str:
    marker = line.rsplit("sha256:", 1)
    hexes = marker[1].strip() if len(marker) == 2 else ""
    return hexes if hexes and all(char in "0123456789abcdef" for char in hexes) else ""


def network_rules(text: str, ends: Optional[store.StoreEndpoints] = None) -> Optional[NetworkRules]:
    """The rules in a rendered policy *text*, None when it carries no digest (an unsigned render);
    *ends*: the store's endpoints (:func:`store_ports_closed`, read when not given)."""
    lines = text.split("\n")   # as the launcher reads it: a path may hold every other line break
    digest = _digest(lines[1]) if len(lines) > 1 else ""
    if not digest:
        return None
    ports: set[int] = set()
    blocked = docker = closed = False
    egress = 0
    for line in lines[2:]:
        name, _, value = line.partition(" ")
        if name == "local-ports":
            blocked = value == "block"
        elif name in ("allow-port", "dashboard-port") and value.isdigit():
            ports.add(int(value))
        elif name == "docker":
            docker = value == "refuse"
        elif name == "egress-port" and value.isdigit() and 0 < int(value) < 65536:
            egress = int(value)
        elif name == "internet":
            closed = value == "closed"
    return NetworkRules(digest, blocked, tuple(sorted(ports)) if blocked else (), docker, store_ports_closed(ends),
                        egress_port=egress, internet_closed=closed and not egress)


__all__ = ["SCOPE_DIGEST_CHARS", "NetworkRules", "network_rules", "store_ports_closed"]
