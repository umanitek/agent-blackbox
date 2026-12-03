"""Is an ssh destination clearly ANOTHER machine? (FIX-0622, BB-LINUX-044, owner decision D-16.)

A command an agent runs only on another machine through ssh (``ssh vps 'cat ~/.ssh/authorized_keys'``)
was judged as if it ran here, and refused as a change to this machine's startup items or Blackbox's
settings. Treating every ssh command as remote is not safe: ``ssh localhost '…'`` (or an alias of
this machine) acts HERE. So a destination is remote only when nothing says it could be this machine
— anything uncertain is judged as local (the protective reading):

* not a loopback or unspecified address (``localhost``, ``127.0.0.0/8``, ``::1``, ``0.0.0.0``) and not
  one of this machine's own names or interface addresses;
* not an ``/etc/hosts`` name for one of those;
* not an alias in the person's ssh config (``~/.ssh/config``, its ``Include`` files one level deep)
  whose ``HostName`` is one of those, and no matching block that runs a local command
  (``ProxyCommand``, ``LocalCommand``, ``KnownHostsCommand``) or that can not be read.

Local files only (no DNS lookup: the hot path never touches the network). Kept a few seconds.

Usage::

    is_remote("deploy@203.0.113.7")   # True
    is_remote("localhost")            # False
"""

from __future__ import annotations

import fnmatch
import glob
import ipaddress
import logging
import os
import re
import socket
import threading
import time
from typing import Optional

from ..bounded_files import read_small_text

logger = logging.getLogger(__name__)

#: Names that always mean this machine.
LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "local", ""})
#: ssh config keywords that run something on THIS machine for a destination.
LOCAL_RUNNERS = ("proxycommand", "localcommand", "knownhostscommand")
HOSTS_FILE = "/etc/hosts"
MAX_FILE_BYTES = 256 * 1024
MAX_INCLUDES = 16
KEEP_SECONDS = 5.0

_lock = threading.Lock()
_kept: dict[str, tuple[float, frozenset[str]]] = {}


def _own_addresses() -> frozenset[str]:
    """This machine's names and interface addresses (lower case), kept :data:`KEEP_SECONDS`."""
    with _lock:
        found = _kept.get("own")
        if found and time.monotonic() - found[0] < KEEP_SECONDS:
            return found[1]
    names = {socket.gethostname().lower()}
    names |= {name.split(".", 1)[0] for name in set(names)} | {name.split(".", 1)[0] + ".local" for name in set(names)}
    try:
        import psutil
        names |= {str(address.address).split("%", 1)[0].lower() for entries in psutil.net_if_addrs().values() for address in entries
                  if address.family in (socket.AF_INET, socket.AF_INET6)}
    except Exception as exc:  # health: allow BLE001 -- no interface list: the names alone (loopback is always checked)
        logger.debug("blackbox: interface addresses unavailable: %s", exc)
    own = frozenset(names)
    with _lock:
        _kept["own"] = (time.monotonic(), own)
    return own


def _local_address(text: str) -> bool:
    """True when *text* is a loopback / unspecified address or one of this machine's own."""
    value = text.strip("[]").split("%", 1)[0].lower()
    if value in LOOPBACK_NAMES or value in _own_addresses():
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _hosts_file_local(name: str) -> bool:
    """True when ``/etc/hosts`` maps *name* to a local address."""
    for line in (read_small_text(HOSTS_FILE, MAX_FILE_BYTES) or "").splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2 and name in (word.lower() for word in words[1:]) and _local_address(words[0]):
            return True
    return False


def _config_lines(path: str, depth: int = 0) -> Optional[list[list[str]]]:
    """The person's ssh config as ``[keyword, value…]`` lines, ``Include`` files put in one level
    deep; None when a file that exists can not be read (uncertain)."""
    if not os.path.exists(path):
        return []
    text = read_small_text(path, MAX_FILE_BYTES)
    if text is None:
        return None
    lines: list[list[str]] = []
    for raw in text.splitlines():
        words = raw.split("#", 1)[0].replace("=", " ", 1).split()
        if not words:
            continue
        if words[0].lower() == "include":
            if depth:
                return None   # deeper includes: not read, so uncertain
            for pattern in words[1:]:
                expanded = os.path.expanduser(pattern if os.path.isabs(os.path.expanduser(pattern)) else os.path.join("~/.ssh", pattern))
                for included in sorted(glob.glob(expanded))[:MAX_INCLUDES]:
                    more = _config_lines(included, depth + 1)
                    if more is None:
                        return None
                    lines += more
            continue
        lines.append([words[0].lower(), *words[1:]])
    return lines


def _config_says_local(host: str, home: str) -> bool:
    """True when a ``Host`` block of the person's ssh config matching *host* points at this machine,
    runs a local command, or the config can not be read."""
    lines = _config_lines(os.path.join(home, ".ssh", "config"))
    if lines is None:
        return True
    matching = True   # lines before the first Host block apply to every host
    for words in lines:
        keyword, values = words[0], [value.lower() for value in words[1:]]
        if keyword == "match":
            matching = True   # a Match block can apply to anything: read its settings too
        elif keyword == "host":
            matching = any(fnmatch.fnmatch(host, pattern) for pattern in values if not pattern.startswith("!"))
        elif matching and (keyword in LOCAL_RUNNERS or (keyword == "hostname" and values and _named_local(values[0]))):
            return True
    return False


def _named_local(name: str) -> bool:
    return _local_address(name) or _hosts_file_local(name)


#: A host NAME this test can judge: dot-separated labels of letters, digits and hyphens, the last one
#: holding a letter (``2130706433``, ``0x7f000001``, ``127.1`` are addresses the resolver reads as
#: loopback, never names). Anything else that is not a strict IP literal is uncertain, so local.
_HOST_NAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9-]*[a-z][a-z0-9-]*$")


def _judgeable(host: str) -> bool:
    """True for a strict IP literal (``ipaddress``) or a :data:`_HOST_NAME`; False for every other
    spelling (numeric or hex shorthand, a trailing dot, ``*.localhost``, a mapped IPv6 of IPv4) —
    those are judged local (pentest 2026-12-03)."""
    try:
        address = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        try:
            socket.inet_aton(host)   # an address in shorthand (0x7f000001, 127.1, 017700000001): not a name
            return False
        except OSError:
            return bool(_HOST_NAME.match(host)) and not (host == "localhost" or host.endswith(".localhost"))
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped is None and not getattr(address, "sixtofour", None)


def is_remote(destination: str, home: Optional[str] = None) -> bool:
    """True only when ssh *destination* (``[user@]host``, ``[::1]``) is clearly another machine (see
    the module doc); False for this machine and for anything uncertain."""
    host = destination.rsplit("@", 1)[-1].strip().lower()
    if not host or not _judgeable(host):
        return False
    if _named_local(host):
        return False
    return not _config_says_local(host, home or os.path.expanduser("~"))


__all__ = ["LOCAL_RUNNERS", "LOOPBACK_NAMES", "is_remote"]
