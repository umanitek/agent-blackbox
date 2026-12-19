"""Where Blackbox's own node keeps its triple store listening, read from the node's config file.

WHY (pentest 2026-12-03, E7): the store takes SPARQL updates with no authentication of its own, and
self-protection guarded only the dashboard's and the node's ports — a write straight to the store
(wiping or forging the rules Blackbox blocks on) was not even seen. The store's port is not in
Blackbox's config; the installer writes it into the node's ``config.json`` (``store.options.port``
for the node-managed Oxigraph, ``store.options.url`` for Blazegraph), so it is read from there.

Local and bounded: one small file, no network. Another program's store on the default port is not
Blackbox's: the default is guarded only when the node's config says its store uses it.

Usage::

    configured_ports()   # (7879,) — the ports a write to which is a write to the rule store
"""

from __future__ import annotations

import json
import re

from .. import config, constants
from ..bounded_files import read_small_text
from .blocked_ports import BROWSER_BLOCKED_PORTS

#: The port the node's managed Oxigraph takes when its config names none.
DEFAULT_OXIGRAPH_PORT = 7878
#: Every port the node's own store may be on, for a config that can not say which.
_ANY_STORE_PORT = tuple(sorted({DEFAULT_OXIGRAPH_PORT, *BROWSER_BLOCKED_PORTS}))
_MAX_CONFIG_BYTES = 256 * 1024


def configured_ports() -> tuple[int, ...]:
    """The loopback ports the node's store answers on, per the node's own config: the port or
    address it names, or the node-managed default when it names an Oxigraph store and no port.
    () when there is no node config here (no Blackbox node, nothing to guard).

    A config that is THERE but can not be read or parsed (too large, unreadable, not JSON, the wrong
    shape) gives every port the store may be on, never (): WHY (security finding, Linux store ports reopen):
    the sandbox closes exactly these ports, so "no port" from a spoilt file reopened the store to
    every sandboxed agent — fail closed (LES-159)."""
    path = config.dkg_home() / "config.json"
    ports: set[int] = set()
    try:
        text = read_small_text(str(path), _MAX_CONFIG_BYTES)
        if not text:
            return _ANY_STORE_PORT if path.exists() or path.is_symlink() else ()
        data = json.loads(text)
        store = data.get("store") or {}
        options = store.get("options") or {}
        if str(options.get("port") or "").isdigit():
            ports.add(int(options["port"]))
        named = re.search(r":(\d{2,5})(?:/|$)", str(options.get("url") or ""))
        if named:
            ports.add(int(named.group(1)))
        if not ports and str(store.get("backend") or "").startswith("oxigraph"):
            ports.add(DEFAULT_OXIGRAPH_PORT)
    except (ValueError, AttributeError, TypeError, OSError):
        return _ANY_STORE_PORT   # a config that is there but unreadable: all of them, never none
    return tuple(sorted(port for port in ports if 0 < port < 65536))
