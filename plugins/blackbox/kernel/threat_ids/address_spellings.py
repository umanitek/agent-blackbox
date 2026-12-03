"""An address written another way: a number, hex, short dotted form, a bracketed or IPv4-mapped IPv6.

WHY (pentest 2026-12-03, E12): a graph-listed IP reached as ``http://3405803783/``,
``http://0xcb007107/`` or ``http://[::ffff:203.0.113.7]/`` matched no ``ioc:ip:`` rule: the IOC
scan read only plain dotted IPv4, and the number was looked up as a domain. These give the scan
(``detection.content_scanners``) the address such a host IS, in the form a listed IP is stored in.

Usage::

    written_address("3405803783")              # "203.0.113.7"
    written_address("example.com")             # "" — a name
    bracketed_url_hosts("curl http://[::1]:8/")   # [("::1", "8")]
"""

from __future__ import annotations

import ipaddress
import re
import socket

_DOTTED_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
#: An IPv4 address in the shorthand a resolver still reads: one to four parts, decimal, octal or hex.
_NUMERIC_HOST = re.compile(r"^(?:0x[0-9a-f]{1,8}|\d{1,11})(?:\.(?:0x[0-9a-f]{1,8}|\d{1,11})){0,3}$", re.IGNORECASE)
#: A URL whose host is a bracketed IPv6 address: scheme, host, port.
_BRACKET_URL = re.compile(r"(https?)://(\[[0-9A-Fa-f:.%]{2,45}\])(?::(\d{1,5}))?", re.IGNORECASE)
_DEFAULT_PORTS = {"http": "80", "https": "443"}


def written_address(host: str) -> str:
    """The address *host* (a URL's host) is when it is one in another spelling; "" for a name or a
    plain dotted IPv4 (already read as itself)."""
    if host.startswith("[") and host.endswith("]"):
        try:
            address = ipaddress.IPv6Address(host[1:-1].split("%", 1)[0])
        except ValueError:
            return ""
        return str(address.ipv4_mapped or address)
    if not _NUMERIC_HOST.match(host) or (_DOTTED_IPV4.match(host) and not re.search(r"(?:^|\.)0\d", host)):
        return ""
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return ""


def bracketed_url_hosts(text: str) -> list[tuple[str, str]]:
    """``(address, port)`` for every URL in *text* whose host is a bracketed IPv6 address (the port
    it names, or its scheme's default)."""
    out = []
    for found in _BRACKET_URL.finditer(text):
        address = written_address(found.group(2))
        if address:
            out.append((address, found.group(3) or _DEFAULT_PORTS[found.group(1).lower()]))
    return out
