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

from .. import constants
from ..bounded_files import read_small_text

#: The port the node's managed Oxigraph takes when its config names none.
DEFAULT_OXIGRAPH_PORT = 7878
_MAX_CONFIG_BYTES = 256 * 1024


def configured_ports() -> tuple[int, ...]:
    """The loopback ports the node's store answers on, per the node's own config: the port or
    address it names, or the node-managed default when it names an Oxigraph store and no port.
    () when there is no node config here (no Blackbox node, nothing to guard)."""
    ports: set[int] = set()
    try:
        data = json.loads(read_small_text(str(constants.blackbox_dkg_home() / "config.json"), _MAX_CONFIG_BYTES) or "{}")
        store = data.get("store") or {}
        options = store.get("options") or {}
        if str(options.get("port") or "").isdigit():
            ports.add(int(options["port"]))
        named = re.search(r":(\d{2,5})(?:/|$)", str(options.get("url") or ""))
        if named:
            ports.add(int(named.group(1)))
        if not ports and str(store.get("backend") or "").startswith("oxigraph"):
            ports.add(DEFAULT_OXIGRAPH_PORT)
    except (ValueError, AttributeError, TypeError):
        return ()   # an unreadable node config names no port
    return tuple(sorted(port for port in ports if 0 < port < 65536))
