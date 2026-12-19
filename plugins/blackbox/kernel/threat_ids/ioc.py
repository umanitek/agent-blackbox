"""IOC identifiers: the network and crypto indicator types, their canonical spellings and the
shape each canonical value must have — ``ioc:<type>:<normalized value>``.

Moved whole out of the package's ``__init__``, which re-exports every public name here, so
``threat_ids.ioc_identifier`` and every other caller is unchanged. Two nodes that see the same
indicator must derive the same identifier, and a live match must spell a value exactly as the
graph does. The TypeScript mirror is ``integrations/openclaw/src/quads.ts`` (``canonicalIp``).

Usage::

    ioc_identifier("domain", "Evil.Example.")            # "ioc:domain:evil.example"
    parse_ioc_identifier("ioc:ip:203.0.113.7")           # ("ip", "203.0.113.7")
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Optional

from ..whole_numbers import whole_number

__all__ = ['ADDRESS_TYPES', 'EVM_ADDRESS_RE', 'EVM_ADDRESS_WRITTEN_RE', 'IOC_TYPES', 'MAX_IOC_VALUE_CHARS', 'OWN_NETWORKS', 'entity_iri', 'ioc_identifier', 'ioc_value_is_well_formed', 'is_rule_value', 'normalize_ioc_value', 'parse_ioc_identifier']


#: The indicator types a published ``ioc:`` threat can carry. ``domain``/``url``/
#: ``ip`` are network indicators and ``endpoint`` an exact address AND port (``ip:port``,
#: ``[ipv6]:port``: a listed endpoint never blocks the bare IP, which may be shared hosting);
#: ``hash`` is a file digest; ``wallet``/``contract`` are crypto addresses.
IOC_TYPES = ("domain", "url", "ip", "endpoint", "hash", "wallet", "contract")
#: The ports an endpoint may name.
PORT_RANGE = range(1, 65536)

#: An EVM address in its canonical prefix (a graph value, an agent address): ``0x`` + 40 hex digits.
EVM_ADDRESS_RE = re.compile(r"0x[a-fA-F0-9]{40}")
#: An EVM address as it may be WRITTEN in text an agent sends: the prefix in either case (``0X`` is the same address).
#: Found with this, stored lower-case (:func:`normalize_ioc_value`), so it meets the graph's one spelling (LES-105).
EVM_ADDRESS_WRITTEN_RE = re.compile(r"0[xX][a-fA-F0-9]{40}")


def _idna_host(host: str) -> str:
    """Punycode-normalize an internationalized hostname (KI-026).

    The unicode and punycode spellings of one domain are the SAME network
    name; without this, ``münchen.example`` and ``xn--mnchen-3ya.example``
    would derive different identifiers and split corroboration counting.
    ASCII hosts pass through untouched; malformed labels fail open verbatim
    (a broken name that cannot match is safer than a dropped finding).
    """
    if all(ord(ch) < 128 for ch in host):
        return host
    try:
        return host.encode("idna").decode("ascii")
    except Exception:
        return host


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    """Canonicalize an IOC value so a graph id and a live match are identical.

    Domains/URLs/IPs/EVM-addresses/hashes lower-case (the network + EVM name
    spaces are case-insensitive); base58 crypto addresses (BTC/Solana) are
    case-*sensitive* and kept verbatim. URLs drop a trailing slash and lower
    only scheme+host so the path stays exact; IPs drop any ``:port``.
    Internationalized domain/URL hosts are punycode-normalized so unicode and
    punycode spellings of one domain converge on one identifier.
    """
    t = (ioc_type or "").strip().lower()
    raw = str(value or "").strip()
    if not raw:
        return ""
    if t == "domain":
        return _idna_host(raw.rstrip(".").lower())
    if t == "url":
        parts = raw.split("://", 1)
        if len(parts) == 2:
            host_path = parts[1].split("/", 1)
            host = _idna_host(host_path[0].lower())
            rest = ("/" + host_path[1]) if len(host_path) == 2 else ""
            raw = f"{parts[0].lower()}://{host}{rest}"
        return raw.rstrip("/")
    if t == "ip":
        return _canonical_ip(raw)
    if t == "endpoint":
        return _canonical_endpoint(raw)
    if t == "hash":
        return raw.lower()
    if t in ("wallet", "contract"):
        return raw.lower() if EVM_ADDRESS_WRITTEN_RE.fullmatch(raw) else raw
    return raw


def _canonical_ip(raw: str) -> str:
    """IPv4 ``a.b.c.d[:port]`` → ``a.b.c.d`` (unchanged since day one, so no
    existing identifier moves). IPv6 (two or more colons) → RFC 5952 compressed
    lower-case form via :mod:`ipaddress`, accepting ``[addr]:port`` and a zone
    suffix; an unparseable value is returned verbatim so the grammar refuses
    it rather than this function guessing (KI-193)."""
    if raw.count(":") < 2:
        return raw.split(":", 1)[0]
    candidate = raw
    if candidate.startswith("["):
        if "]" not in candidate:
            return raw   # an unclosed bracket is malformed, not something to repair
        candidate = candidate[1:].split("]", 1)[0]
    candidate = candidate.split("%", 1)[0]
    try:
        return _ipv6_text(ipaddress.IPv6Address(candidate))
    except ValueError:
        return raw


def _endpoint_text(raw: str) -> Optional[str]:
    """``ip:port`` in its one spelling — the address as :func:`_canonical_ip` writes it (IPv6
    inside ``[ ]``), the port a plain number in :data:`PORT_RANGE` — or None when *raw* is not
    an IP address with such a port (a host name, a bare IP, an IPv6 address without brackets)."""
    host, sep, port = raw.rpartition(":")
    number = whole_number(port, PORT_RANGE.stop)   # a longer number is the ceiling: no port
    if not sep or number is None or number not in PORT_RANGE:
        return None
    bracketed = host.startswith("[") and host.endswith("]")
    try:
        address = ipaddress.ip_address(host[1:-1] if bracketed else host)
    except ValueError:
        return None
    if (address.version == 6) != bracketed:
        return None
    return f"[{_ipv6_text(address)}]:{number}" if bracketed else f"{address}:{number}"


def _canonical_endpoint(raw: str) -> str:
    """:func:`_endpoint_text`, or *raw* verbatim when it is not an endpoint, so the grammar
    refuses it rather than this function guessing (KI-193)."""
    return _endpoint_text(raw) or raw


def _ipv6_text(address: ipaddress.IPv6Address) -> str:
    """The one spelling of an IPv6 address on every Python (KI-339).

    RFC 5952 compressed lower-case, except an IPv4-mapped address, which is spelt
    ``::ffff:a.b.c.d`` here (RFC 5952 §5) instead of trusting ``compressed``: CPython
    3.11.7 prints ``::ffff:c000:280`` and 3.11.15 / 3.13+ ``::ffff:192.0.2.128``, so
    two nodes on different patch levels minted different identifiers for one address
    (LES-043). The TS mirror (integrations/openclaw/src/quads.ts canonicalIp) matches.
    """
    mapped = address.ipv4_mapped
    return f"::ffff:{mapped}" if mapped is not None else address.compressed


def _is_canonical_ipv6(value: str) -> bool:
    """True only for the exact spelling :func:`_ipv6_text` gives."""
    try:
        return _ipv6_text(ipaddress.IPv6Address(value)) == value
    except ValueError:
        return False


#: The shape a canonical IOC value must have, per type (§07: an allowlist
#: grammar per field — ingest refuses anything else, never repairs it).
#: Hosts: ASCII labels (Punycode after :func:`_idna_host`), ≤16 labels, a
#: letter-led top label; URLs: http(s), a host or IPv4, optional port, a path
#: free of whitespace and the characters that end a URL in HTML/shell;
#: IPs: IPv4, or IPv6 in RFC 5952 compressed form (KI-193); hashes: 32–128 hex, optionally
#: ``md5:``/``sha1:``/``sha256:``/``sha512:``-prefixed at that algorithm's length;
#: wallets/contracts: one alphanumeric token (EVM hex, base58, bech32).
_HOST_SHAPE = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,16}[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
_IPV4_SHAPE = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IOC_VALUE_SHAPES = {
    "domain": re.compile(_HOST_SHAPE),
    "url": re.compile(rf"https?://(?:{_HOST_SHAPE}|{_IPV4_SHAPE})(?::\d{{1,5}})?(?:[/?#][^\s<>\"'`\\^{{}}|\[\]]*)?"),
    "ip": re.compile(_IPV4_SHAPE),   # IPv6 is checked by ipaddress, not a regex (see ioc_value_is_well_formed)
    "endpoint": re.compile(rf"(?:{_IPV4_SHAPE}|\[[0-9a-f:.]+\]):[1-9]\d{{0,4}}"),   # address checked below
    # A digest is bare hex, or algorithm-prefixed with the length that algorithm has —
    # the form detection emits and the verified graph lists (KI-354).
    "hash": re.compile(r"(?:md5:[a-f0-9]{32}|sha1:[a-f0-9]{40}|sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128}|[a-f0-9]{32,128})"),
    "wallet": re.compile(r"[A-Za-z0-9]{20,128}"),
    "contract": re.compile(r"[A-Za-z0-9]{20,128}"),
}
MAX_IOC_VALUE_CHARS = 2048


def ioc_value_is_well_formed(ioc_type: str, value: str) -> bool:
    """Whether a CANONICAL IOC value (see :func:`normalize_ioc_value`) has the
    shape its type allows. False for an unknown type or an over-long value.
    Hosts are bounded to 253 characters as DNS is."""
    kind = (ioc_type or "").strip().lower()
    shape = _IOC_VALUE_SHAPES.get(kind)
    if shape is None or not value or len(value) > MAX_IOC_VALUE_CHARS:
        return False
    if kind == "ip" and ":" in value:
        return _is_canonical_ipv6(value)   # KI-193: IPv6 in its one canonical spelling
    if kind == "endpoint":   # an IP address and a port in range, in the one spelling
        return shape.fullmatch(value) is not None and _endpoint_text(value) == value
    if kind == "domain" and len(value) > 253:
        return False
    return shape.fullmatch(value) is not None


def entity_iri(canonical_type: str, normalized_value: str) -> str:
    """The bb entity IRI of one threat: ``urn:blackbox:entity:<type>:<sha256(type NUL value)>`` —
    exactly as the publisher mints ``bb:observes``, so every source that lists the threat (and a
    correction naming it) points at the same entity. *normalized_value* is the canonical value."""
    kind = (canonical_type or "").strip().lower()
    return f"urn:blackbox:entity:{kind}:" + hashlib.sha256(f"{kind}\x00{normalized_value}".encode("utf-8", "surrogatepass")).hexdigest()


#: The indicator types that name a network address.
ADDRESS_TYPES = ("ip", "endpoint")
#: Address ranges that name a person's OWN network, never an attacker: a graph entry in one is
#: never a rule. Private use (RFC 1918, RFC 4193), shared carrier and VPN space (100.64.0.0/10:
#: CGNAT, Tailscale), loopback, link-local (169.254.0.0/16 holds the cloud metadata services),
#: "this network" / unspecified, broadcast and multicast.
OWN_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "0.0.0.0/8", "255.255.255.255/32", "224.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
))


def is_rule_value(ioc_type: str, value: str) -> bool:
    """Whether a CANONICAL value may become a threat rule. Every type but an address passes; an
    ``ip`` or ``endpoint`` must be well-formed and outside :data:`OWN_NETWORKS`.
    WHY: such an address names someone's own router, VPN or cloud machine, never an attacker on
    the internet; a graph entry for one (the July import holds 192.168.54.1, 169.254.169.254 and
    three 100.64.0.0/10 addresses) must never block or flag it. An IPv4-mapped IPv6 address is
    judged by its IPv4 address. A ``domain`` whose value is an IP address (the July import files
    169.254.169.254 as one) is judged as that ``ip`` (FIX-0555)."""
    kind = (ioc_type or "").strip().lower()
    if kind == "domain" and _is_address(value):
        kind = "ip"
    if kind not in ADDRESS_TYPES:
        return True
    if not ioc_value_is_well_formed(kind, value):
        return False
    address = ipaddress.ip_address(value if kind == "ip" else value.rpartition(":")[0].strip("[]"))
    address = getattr(address, "ipv4_mapped", None) or address
    return not any(address.version == net.version and address in net for net in OWN_NETWORKS)


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def parse_ioc_identifier(identifier: str) -> Optional[tuple[str, str]]:
    """``(type, value)`` of a well-formed ``ioc:<type>:<value>`` identifier, else None.

    The reading half of :func:`ioc_identifier`: a known type and a value of the shape that type
    allows (:func:`ioc_value_is_well_formed`). Four curator sources each split and checked this
    by hand. Usage::

        parsed = parse_ioc_identifier("ioc:domain:evil.example")    # ("domain", "evil.example")
    """
    parts = identifier.split(":", 2) if isinstance(identifier, str) else []
    if len(parts) != 3 or parts[0] != "ioc" or not ioc_value_is_well_formed(parts[1], parts[2]):
        return None
    return parts[1], parts[2]


def ioc_identifier(ioc_type: str, value: str) -> str:
    """``ioc:{type}:{normalized-value}`` — the shared IOC id (see :func:`normalize_ioc_value`)."""
    return f"ioc:{(ioc_type or '').strip().lower()}:{normalize_ioc_value(ioc_type, value)}"
