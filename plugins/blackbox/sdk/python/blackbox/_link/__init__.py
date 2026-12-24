"""The connection state one client keeps (``client.Link``): where the engine is, and, once it answered and proved
itself, its record, transport and the owner key; why it is not connected when it is not. Moved out of ``client`` (the
size limit); the client is its only user.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING, Mapping, Optional

from .. import discovery, errors
from .._engine_floor import check_version, read_health
from ..transport import OwnerProof, Transport

if TYPE_CHECKING:
    from ..client import ClientOptions

log = logging.getLogger("blackbox")


class Link:
    """The connection state one client keeps: where the engine is, and — once it answered and proved itself
    — its record, transport and the owner key. Not shared between clients."""

    def __init__(self, home: Optional[Path], port: int, *, as_agent: bool, options: ClientOptions,
                 environ: Mapping[str, str] = os.environ):
        self.home, self.port, self.as_agent, self.options, self.environ = home, port, as_agent, options, environ
        self.owner_unavailable = ""
        # Not connected, but a key this program may use waits in the home: a HINT for ``scope`` until the next call is
        # refused or connects (the key is proven only then).
        self.owner_expected = False
        self.why_not_running = "not running"   # errors.NOT_CONNECTED_WHY: why connect() or the last call left it unconnected
        self.record: Optional[discovery.EngineRecord] = None
        self.transport: Optional[Transport] = None
        self.token = ""

    def establish(self) -> None:
        """Connect now; raise the typed error when it can not (``EngineNotRunning`` when nothing answers)."""
        timeout, expected = self.options.timeout, None
        home = self.home
        if home is None:
            named = read_health(Transport("127.0.0.1", self.port, timeout=timeout)).home
            if not named:
                # WHY no base_url on an identity error: its help link must never point at the program that could
                # not prove it is Blackbox (an impostor serves what it likes); it names the default engine's page.
                raise errors.EngineIdentityUnproven(f"the program on port {self.port} does not name an engine home")
            home, expected = Path(named), self.port
            # J14: an owner believes only the expected home; any program can set up a home and a key of its own.
            believed = {os.path.realpath(path) for path in discovery.expected_homes(self.environ)}
            if not self.as_agent and os.path.realpath(home) not in believed:
                raise errors.EngineIdentityUnproven(
                    f"the engine on port {self.port} names {home}, not the expected {sorted(believed)[0]}; "
                    "pass home= to use another engine home")
        record = discovery.read_record(home)
        if expected is not None and record.port != expected:
            raise errors.EngineIdentityUnproven(
                f"the engine on port {expected} names {home}, whose record is for port {record.port}")
        transport = Transport("127.0.0.1", record.port, timeout=timeout)
        key = "" if self.as_agent else discovery.read_owner_key(home)
        if not self.as_agent and not discovery.KEY_PERMISSIONS_CHECKABLE and (home / discovery.KEY_FILE).exists():
            self.owner_unavailable = discovery.NOT_SUPPORTED
            log.warning("blackbox: %s", discovery.NOT_SUPPORTED)
        owner = OwnerProof(key, record.port, record.instance_id) if key else None
        check_version(read_health(transport, owner), transport.base_url)   # proven first when owner
        self.home, self.record, self.transport, self.token, self.why_not_running = home, record, transport, key, ""

    def reconnect(self) -> None:
        """:meth:`establish`, recording why when it can not (``why_not_running``, ``errors.NOT_CONNECTED_WHY``), at
        ``connect()`` and on every later call alike, so the reason is never an old one."""
        try:
            self.establish()
        except tuple(errors.NOT_CONNECTED_WHY) as failure:
            self.why_not_running = errors.not_connected_why(failure)
            raise

    def owner(self) -> Optional[OwnerProof]:
        """What proves each owner connection (None for an agent client)."""
        return OwnerProof(self.token, self.record.port, self.record.instance_id) if self.token and self.record else None

    def drop(self) -> None:
        self.owner_expected = self.owner_expected or bool(self.token)   # WHY: a dropped owner reconnects as the owner
        self.why_not_running = "connection lost" if self.transport is not None else self.why_not_running
        self.record, self.transport, self.token = None, None, ""


__all__ = ["Link"]
