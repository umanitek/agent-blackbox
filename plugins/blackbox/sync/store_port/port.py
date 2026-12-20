"""Keep the node's store on a port from the kernel's one list (``kernel.store.blocked_ports``).

Those are ports web browsers do not open, so only programs on this machine reach the store. This is
a limit in the browser, not in the store: the sandbox and firewall lists are what keep agents away
from it, and they close the same ports.

Node.js's own ``fetch``, which the node uses to reach its store, does not open them either. So the
node gets a preload (``node_preload.cjs``, through ``NODE_OPTIONS``). In the process that runs the
store, and only there, it

1. moves the port in the node's config when it is not on the list, or when another program has taken
   it, and does not let the node start when it cannot;
2. lets ``fetch`` reach that one port.

Without the preload the node cannot reach a store on a listed port, and stays down. WHY the preload
moves the port, and not an installer: the config and the node's environment are two writes. An
update cut between them would leave a node that cannot start; this way it runs as before until its
first start with the preload, and that start does both.

A Blazegraph store's port belongs to its container, which the installer publishes again on a listed
port with the same data volume (``blackbox-blazegraph-move.mjs``, :data:`MOVE_RECORD`); the preload
settles such a move when it was cut short. Nothing but the port changes, so nothing is synced again. On Windows nothing starts
the node with the preload every time, so its store stays where it is (:data:`SUPPORTED`).

The installer runs this file by path, before the plugin can be imported, so it uses the standard
library only::

    python port.py prepare <dkg_home> "<NODE_OPTIONS>"   # prints the NODE_OPTIONS to start the node with
    python port.py check <dkg_home>                      # exit 0: on a listed port; 1: not yet; 3: not Blackbox's store
"""

from __future__ import annotations

import json
import os
import runpy
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Optional

if __package__:
    from ...kernel.store import BROWSER_BLOCKED_PORTS
else:   # run by path, by the installer
    BROWSER_BLOCKED_PORTS = runpy.run_path(
        str(Path(__file__).resolve().parents[2] / "kernel" / "store" / "blocked_ports.py"))["BROWSER_BLOCKED_PORTS"]

MANAGED_BACKEND, BLAZEGRAPH_BACKEND = "oxigraph-server", "blazegraph"
#: Whether this system's starts of the node carry the preload: macOS and Linux services do. On Windows
#: the sign-in task is written by its installer without it, and a moved store would be out of reach.
SUPPORTED = sys.platform != "win32"
#: Where the node's store is (:func:`state`): on a listed port, on another one, or not Blackbox's to move.
LISTED, ORDINARY, NOT_OURS = "listed", "ordinary", "not ours"
#: The preload's name in the node's home, where every start of the node finds it.
PRELOAD_NAME = "blackbox-store-port.cjs"
#: The record of a Blazegraph container's move, in the node's home while it is under way.
MOVE_RECORD = "blackbox-store-move.json"
_PRELOAD_SOURCE = Path(__file__).with_name("node_preload.cjs")
_PORTS_PLACEHOLDER = "/*BLOCKED_PORTS*/[]"


class StorePortError(RuntimeError):
    """The preload could not be put in place; the node must not be started without it."""


def prepare(dkg_home: str | Path, node_options: str = "") -> str:
    """Put the preload in *dkg_home* and return the ``NODE_OPTIONS`` to start its node with:
    *node_options* plus the preload. Run it before every start; it writes nothing when nothing
    changed. The port itself moves when the node starts. Where the system's own starts of the node do
    not carry the preload (:data:`SUPPORTED`) it does nothing. Raises :class:`StorePortError`."""
    if not SUPPORTED:
        return node_options
    home = Path(dkg_home).expanduser().absolute()
    try:
        source = _PRELOAD_SOURCE.read_text(encoding="utf-8-sig")
        if source.count(_PORTS_PLACEHOLDER) != 1:
            raise StorePortError("the node preload has no place for its port list")
        home.mkdir(parents=True, exist_ok=True)
        _write(home / PRELOAD_NAME, source.replace(_PORTS_PLACEHOLDER, json.dumps(list(BROWSER_BLOCKED_PORTS))))
    except OSError as exc:
        raise StorePortError(f"the node preload could not be written: {exc}") from exc
    option, options = _require_option(home), str(node_options or "").strip()
    return options if option in options else f"{options} {option}".strip()


def preloaded(node_options: str, dkg_home: str | Path) -> bool:
    """True when *node_options* loads the preload of the node in *dkg_home*."""
    return _require_option(Path(dkg_home).expanduser().absolute()) in str(node_options or "")


def state(dkg_home: str | Path) -> str:
    """Where the config in *dkg_home* puts the node's store: :data:`LISTED`, :data:`ORDINARY` (also
    for a config that cannot be read) or :data:`NOT_OURS` (a store the person runs themselves)."""
    try:
        config: Any = json.loads((Path(dkg_home).expanduser() / "config.json").read_text(encoding="utf-8-sig"))
        store = config.get("store") or {}
        options = store.get("options") or {}
        port: Any = options.get("port")   # the node reads an integer only
        ours = store.get("backend") == MANAGED_BACKEND
        if not ours:
            url = urllib.parse.urlsplit(str(options.get("url") or options.get("queryEndpoint") or ""))
            port = url.port if url.hostname == "127.0.0.1" else None
            ours = store.get("backend") == BLAZEGRAPH_BACKEND and options.get("managedByDkg") is True
    except (OSError, ValueError, AttributeError):
        return ORDINARY
    if type(port) is int and port in BROWSER_BLOCKED_PORTS:
        return LISTED
    return ORDINARY if ours else NOT_OURS


def exposure(dkg_home: str | Path) -> Optional[tuple[str, str]]:
    """``(what is open, what to do)`` while the node's store is not on a listed port, also where the
    store is not moved (:data:`SUPPORTED`: Windows); None when it is on one, or no node is set up here."""
    home = Path(dkg_home).expanduser()
    where = state(home)
    if where == LISTED or not (home / "config.json").is_file():
        return None
    if not SUPPORTED:
        return ("on Windows the DKG node's store stays on its usual port, where web pages may be able to change the "
                "threat rules in it: Windows starts the node without the part that moves it",
                "nothing to run yet: a later Blackbox version moves it on Windows too")
    ports = ", ".join(map(str, BROWSER_BLOCKED_PORTS))
    if where == NOT_OURS:
        return ("the DKG node uses a store you run yourself, and Blackbox can not close its port: web pages and other "
                "programs on this computer may be able to change the threat rules in it",
                f"publish that store on 127.0.0.1 only, on one of the ports {ports}, then run the Blackbox installer with "
                "BLACKBOX_DKG_STORE_URL set to its new address")
    record = home / MOVE_RECORD
    moving = record.read_text(encoding="utf-8-sig", errors="replace") if record.is_file() else ""
    if '"refused"' in moving:
        return ("the DKG node's Blazegraph container is still on its old port, where web pages may be able to change the "
                "threat rules in it: its data is not in the named volume, so Blackbox does not replace it",
                "run the Blackbox installer with --store oxigraph (the threat graph is downloaded again), or move the "
                "container's data into its named volume first")
    back_on_old = fell_back(home)
    if back_on_old:
        return ("the DKG node's Blazegraph container was moved BACK to its old port, where web pages may be able to "
                f"change the threat rules in it: {back_on_old[1]}",
                f"restart the DKG node or this computer, every start tries again; the reason is in {home / 'blackbox-store-move.log'}")
    if moving:
        return ("the DKG node's Blazegraph container is still on its old port, where web pages may be able to change the "
                "threat rules in it: moving it did not succeed yet",
                f"restart the DKG node or this computer, every start tries again; the reason is in {home / 'blackbox-store-move.log'}")
    return ("the DKG node's store is still on its old port, where web pages may be able to change the threat rules in it",
            "run the newest Blackbox installer once; nothing is downloaded again")


def fell_back(dkg_home: str | Path) -> Optional[tuple[float, str]]:
    """``(when, why)`` the move of the node's Blazegraph container last gave up and its old container
    serves again on the old port (blackbox-blazegraph-move.mjs ``servedOld``), while it is so; else None."""
    try:
        record = json.loads((Path(dkg_home).expanduser() / MOVE_RECORD).read_text(encoding="utf-8-sig"))
        served = record.get("servedOld") if record.get("pending") else None
        return (float(served["at"]) / 1000, str(served.get("why") or "")) if served else None
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def _write(path: Path, text: str) -> None:
    """Write *text* to *path* by rename, when it differs; as root, for the node home's owner."""
    if not path.is_symlink() and path.is_file() and path.read_bytes() == text.encode("utf-8"):
        return
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, 0o644)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            owner = path.parent.stat()
            os.chown(temporary, owner.st_uid, owner.st_gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _require_option(home: Path) -> str:
    """The ``NODE_OPTIONS`` entry for the preload in *home*, quoted only when the path has a space
    (Node splits on spaces and reads double quotes; a systemd unit cannot carry the quotes)."""
    path = str(home / PRELOAD_NAME)
    if any(char.isspace() for char in path):
        path = '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return "--require=" + path


def main(argv: list[str]) -> int:
    if argv[:1] == ["check"] and len(argv) == 2:
        return {LISTED: 0, ORDINARY: 1, NOT_OURS: 3}[state(argv[1])]
    try:
        if argv[:1] == ["prepare"] and len(argv) in (2, 3):
            print(prepare(*argv[1:]))
        else:
            print("usage: port.py prepare <dkg_home> [NODE_OPTIONS] | check <dkg_home>", file=sys.stderr)
            return 2
    except StorePortError as exc:
        print(f"blackbox: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
