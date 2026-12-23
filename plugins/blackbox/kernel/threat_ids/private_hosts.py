"""Names and addresses that belong to a person's own network: never sent in a community report.

THE one list (LES-137): the injection-host filter (``community.injection_host_identifier``) and the
share gate (``community.sharing.CommunitySharePolicy.decide``) both read :func:`names_private_host`,
for every domain, url, endpoint and ip report.

WHY (LOOP-002 cycle 18, N9): a page on the person's internal network that carries a known injection
string made an automatic finding naming that page's host. ``wiki.acme.internal``, ``jira.corp`` and
``nas.local`` say where the person works and what runs on their network, and they warn nobody else,
because nobody else can reach them. Such a finding stays in the local audit. It is never shared.

Usage::

    is_private_name("printer.home.arpa")              # True
    names_private_host("url", "http://nas.local/x")   # True
    names_private_host("endpoint", "10.0.0.5:443")    # True (an address in OWN_NETWORKS)
"""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit

from .ioc import is_rule_value

#: Special-use and private name suffixes. RFC 6761 (test, invalid, localhost), RFC 6762 (local, so
#: cluster.local too), RFC 8375 (home.arpa), ICANN's reserved private TLD (internal), and the
#: private suffixes in common use (corp, lan, intra, intranet, localdomain, home, private).
#: ``example`` is deliberately absent: it is a documentation name (RFC 2606), not anyone's network.
PRIVATE_NAME_SUFFIXES = frozenset({
    "test", "invalid", "localhost", "local", "home.arpa", "internal",
    "corp", "lan", "intra", "intranet", "localdomain", "home", "private",
})


def is_private_name(host: str) -> bool:
    """True when the host name *host* is on the person's own network: a single label (``nas``,
    ``intranet``), or a name under :data:`PRIVATE_NAME_SUFFIXES`."""
    name = (host or "").strip().strip(".").lower()
    if not name or "." not in name:
        return True
    return any(name == suffix or name.endswith("." + suffix) for suffix in PRIVATE_NAME_SUFFIXES)


def names_private_host(ioc_type: str, value: str) -> bool:
    """True when an indicator of *ioc_type* (domain, url, endpoint, ip) names a host or address on
    the person's own network: a private name (:func:`is_private_name`) or an address in
    ``OWN_NETWORKS``. Other types name no host and return False. A url whose host cannot be read
    counts as private (fail closed: it is not shared)."""
    kind = (ioc_type or "").strip().lower()
    if kind in ("ip", "endpoint"):
        return not is_rule_value(kind, value)
    if kind == "domain":
        return _host_is_private(value)
    if kind == "url":
        try:
            host = urlsplit(str(value or "").strip()).hostname
        except ValueError:
            return True
        return host is None or _host_is_private(host)
    return False


def _host_is_private(host: Optional[str]) -> bool:
    """A host that is an address is judged as an ``ip``; a name by :func:`is_private_name`."""
    name = (host or "").strip().strip("[]").lower()
    if not is_rule_value("domain", name):   # an address in OWN_NETWORKS
        return True
    return not _looks_like_address(name) and is_private_name(name)


def _looks_like_address(name: str) -> bool:
    return name.replace(".", "").isdigit() or ":" in name
