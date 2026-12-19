"""The internet limit's Seatbelt lines (DEC-142, DEC-157): refusing every connection off this Mac,
naming the agent's proxy port for the launcher, and refusing any listener on the proxy range.
Split out of :mod:`.profile` (a move only) when that file passed the size alarm.

Usage::

    egress_lines(47800)        # the fenced refusal, with the port mark the launcher reads
    internet_closed_lines()    # the same refusal unfenced (no port left, BB-048)
    egress_bind_lines()        # every profile: no listener on the proxy range (BB-047)
"""

from __future__ import annotations

from ...permissions import egress_ports
from .sbpl import quote as _quote, tagged

#: The kind the internet limit's refusals name in the log (the catalogue permission's id).
INTERNET = "internet"

#: The internet limit (DEC-142): the agent reaches the internet only through its own port on the
#: root helper's egress proxy (``helper/src/egress``). Probed on macOS 27.2 (2026-12-12, LOOP-001):
#: refusing ``(remote ip "*:*")`` refuses TCP over IPv4 and IPv6, UDP, ICMP and Network.framework,
#: 20 of 20 runs, with the proxy port allowed last; name lookups still answered until
#: mDNSResponder's socket was refused (LES-235). The lines are fenced (:data:`EGRESS_BEGIN` /
#: :data:`EGRESS_END`) so the launcher can start an agent without them while the proxy does not answer
#: (fail-open). Cost: a refused ``*:*`` closes this Mac's own services too, and no rule order reopens
#: them all while keeping ssh refused (probed 2026-12-12): local services on the listed ports only.
EGRESS_SOCKETS = ("/var/run/mDNSResponder", "/private/var/run/mDNSResponder")
#: System services that fetch on the agent's behalf from OUTSIDE its sandbox, so the refused
#: ``*:*`` does not bind them. Probed on macOS 27.2 (LOOP-001 cycle 4): a background URLSession is
#: downloaded by nsurlsessiond and walked through the limit until these lookups were refused; a
#: WebKit view and an AVPlayer stream were already refused by the limit. Each refusal is proven by
#: a real download in ``test_blackbox_sandbox_macos_egress.py``.
EGRESS_FETCHERS = ("com.apple.nsurlsessiond", "com.apple.nsurlsessiond-launchondemand")
#: mDNSResponder's own Mach service, the name-lookup door besides its socket (:data:`EGRESS_SOCKETS`).
#: Probed on macOS 27.2.1 (LOOP-001 cycle 31): with the socket refused, a Network.framework connect
#: inside the limit still resolved a random ``<r>.127.0.0.2.nip.io`` through this service. Only the
#: connect was refused, so a name, and what is smuggled in it, still left the Mac (LES-235's leak,
#: by another door). Refused, the lookup fails at once (-65563, service not running). Proxied traffic
#: needs no lookup by the agent: the proxy resolves.
EGRESS_RESOLVERS = ("com.apple.dnssd.service",)
EGRESS_PORT_MARK = "; egress-port "
EGRESS_BEGIN, EGRESS_END = "; egress-begin", "; egress-end"


def internet_closed_lines() -> list[str]:
    """Every connection off this Mac, name lookups (:data:`EGRESS_SOCKETS`, :data:`EGRESS_RESOLVERS`)
    and the services that fetch for the agent (:data:`EGRESS_FETCHERS`) refused, unfenced: alone when every proxy port is taken (BB-048: nothing
    for the launcher to strip, so the internet stays closed), and inside :func:`egress_lines`."""
    sockets = "".join(f"\n  (remote unix-socket (path-literal {_quote(path)}))" for path in EGRESS_SOCKETS)
    fetchers = "".join(f'\n  (global-name "{name}")' for name in EGRESS_FETCHERS + EGRESS_RESOLVERS)
    return tagged([f'(deny network-outbound\n  (remote ip "*:*"){sockets})', f"(deny mach-lookup{fetchers})"], INTERNET)


def egress_lines(port: int) -> list[str]:
    """:func:`internet_closed_lines` fenced, with the proxy *port* named for the launcher (its allow
    comes last, :func:`port_lines`)."""
    return [f"{EGRESS_PORT_MARK}{port}", EGRESS_BEGIN, *internet_closed_lines(), EGRESS_END]


def egress_bind_lines() -> list[str]:
    """No sandboxed agent may listen on ANY port of the proxy range (DEC-142, BB-047): a port is how
    a limit knows its proxy, so a program on one (at any address: Seatbelt's ``localhost`` also
    matches this Mac's other addresses) could relay an agent to the internet. In every profile,
    outside the fence, so it holds whether the limit's lines are kept or stripped."""
    return tagged(["(deny network-bind" + "".join(f'\n  (local ip "*:{port}")' for port in egress_ports.ports()) + ")"], INTERNET)


__all__ = ["EGRESS_BEGIN", "EGRESS_END", "EGRESS_FETCHERS", "EGRESS_PORT_MARK", "EGRESS_RESOLVERS", "EGRESS_SOCKETS", "egress_bind_lines", "egress_lines",
           "internet_closed_lines"]
