"""``Wiring``: the pieces one dashboard run builds once and every route reads — the settings, the clients of the local
DKG node and the one node-liveness probe (engine SDK I2, design §12; DEC-283).

Before, each route module loaded the settings and built its own node clients, and the dashboard built its own probe:
the I5 ratchet (``test_blackbox_engine_front.py``) counts those sites, and each moves here one at a time. One
``Wiring`` per app (``create_app`` builds it, the app's ``Engine`` holds the same one), never one per process: two
apps in one process (tests) keep apart.

* :meth:`Wiring.config` — the Blackbox settings, read as ``kernel.config.load_blackbox_config`` reads them (no cache
  of its own yet: a change-aware cache is a behaviour change, for its own commit);
* :meth:`Wiring.graph_client` — THE client for the node the settings name (``DkgClient.for_config``);
* :meth:`Wiring.node_reachable` — is the node answering: cached, debounced, every outage logged once
  (``kernel.node_probe.NodeLiveness``; re-asked off the request, so a poll never waits on it);
* :meth:`Wiring.agents_map` — the agents map, through the reader ``create_app`` hands in (``agents_map=``: the
  dashboard's Docs registry, typed; a Strategy, since the engine may not import the dashboard);
* :meth:`Wiring.operator_health` — the operator's health items and the ruleset's age, read by the reader the app
  handed in (:meth:`Wiring.serve_health`: the dashboard's ``operator_health`` builds the health items, and the engine
  may not import the dashboard), so v1 serves the SAME items as ``GET /api/health``, never a second reader;
* :meth:`Wiring.reports_reader` — a community read (``community.ReportsReader``) behind the node probe with the two
  gates every community read keeps: the graph listed ready (``kernel.node_probe.GraphReadiness``, BB-124) and an
  empty read believed only once witnessed (``kernel.node_probe.EmptyReadWitness``, BB-126). The dashboard registers
  one; v1 makes one when none was (an engine run without the dashboard);
* :meth:`Wiring.sharing_on` — whether community sharing is on as the dashboard's Settings toggle reads it (the switch
  AND a consent in force), by the reader the app handed in (:meth:`Wiring.serve_sharing`, beside the health reader):
  read only, for v1's settings read; the engine never turns sharing on or off (DEC-275).

Pattern: **Facade** over the kernel's config reader, node client and node probe.

Usage::

    wiring = engine.Wiring()
    cfg = wiring.config()
    if wiring.node_reachable(cfg):
        wiring.graph_client(cfg).agent_identity()
"""

from __future__ import annotations

from typing import Any, Callable, Optional, Sequence

from ..kernel import config as kernel_config
from ..kernel import dkg_client
from ..kernel.config import BlackboxConfig
from ..kernel.dkg_client import DkgClient
from ..kernel.health import HealthItem
from ..kernel.node_probe import EmptyReadWitness, GraphReadiness, NodeLiveness
from . import models

#: How long a liveness answer is reused, and how long one check may take (KI-335: /api/status can take a couple of
#: seconds under load, and the debounce absorbs one check that still misses).
LIVENESS_TTL_SECONDS, LIVENESS_TIMEOUT_SECONDS = 15.0, 5.0
#: The operator's health now: its items (``kernel.health``, as ``blackbox status`` prints them) and the seconds since
#: the ruleset was last synced (None: never).
HealthReader = Callable[[], tuple[Sequence[HealthItem], Optional[float]]]
#: Whether community sharing is on now, as the Settings toggle reads it.
SharingReader = Callable[[], bool]


class HealthNotServed(LookupError):
    """The app wired no health reader (a bare app): the engine can not tell, and never answers an empty list."""


class Wiring:
    """The settings, the node's clients and the node probe of one dashboard run (module doc)."""

    def __init__(self, liveness: Optional[NodeLiveness] = None, *,
                 agents_map: Optional[Callable[[], models.AgentMap]] = None) -> None:
        self._liveness = liveness or NodeLiveness(lambda cfg, timeout: self.graph_client(cfg).reachable(timeout=timeout),
                                                  ttl=LIVENESS_TTL_SECONDS, timeout=LIVENESS_TIMEOUT_SECONDS)
        self._agents_map = agents_map
        self._health: Optional[HealthReader] = None
        self._sharing: Optional[SharingReader] = None

    def agents_map(self) -> Optional[models.AgentMap]:
        """The agents map behind "What Blackbox protects", read now by the reader the dashboard wired in (its registry
        ships with the dashboard, which the engine may not import); None when this run has none (a bare engine)."""
        return self._agents_map() if self._agents_map is not None else None

    def config(self) -> BlackboxConfig:
        """The Blackbox settings as saved, with the environment's precedence."""
        return kernel_config.load_blackbox_config()   # read at the call, as each route read it before

    def graph_client(self, cfg: Any = None) -> DkgClient:
        """The client for the node *cfg* (the current settings when None) names."""
        # The class read at the call (kernel.dkg_client.DkgClient), as the dashboard read it when it built its clients.
        return dkg_client.DkgClient.for_config(cfg if cfg is not None else self.config())

    def node_reachable(self, cfg: Any = None) -> bool:
        """Whether the node answers: the cached answer now, re-asked off the request when it is older than its TTL."""
        return self._liveness.reachable(cfg if cfg is not None else self.config())

    def reports_reader(self, ready: Optional[Callable[[Any], bool]] = None) -> Any:
        """A new ``community.ReportsReader`` over this run's node client and probe, gated on *ready* (a
        ``GraphReadiness(...).ready`` the caller shares with its other heavy polls; a new one over the probe when None)
        and with its own empty-read witness (one per reader: it remembers the reads before). Register it with
        ``community.use_reports_reader``, or hand this method to ``community.reports_reader``."""
        from .. import community, ruleset, sync   # the community page's read, and its gates' inputs (module doc)
        witness = EmptyReadWitness(lambda cfg: sync.node_starting(cfg), wait_seconds=ruleset.COMMUNITY_EMPTY_READ_WITNESS_SECONDS)
        return community.ReportsReader(client_for=self.graph_client, reachable=self.node_reachable,
                                       ready=ready or GraphReadiness(self.node_reachable).ready, witness=witness)

    def serve_health(self, reader: HealthReader) -> None:
        """Hand in the app's health reader (``dashboard.community_routes`` does, beside ``GET /api/health``)."""
        self._health = reader

    def operator_health(self) -> tuple[Sequence[HealthItem], Optional[float]]:
        """The health items and the ruleset's age now; :class:`HealthNotServed` when the app wired no reader."""
        if self._health is None:
            raise HealthNotServed("the health items are not set up in this app")
        return self._health()

    def serve_sharing(self, reader: SharingReader) -> None:
        """Hand in the app's sharing reader (``dashboard.community_routes`` does, with the Settings toggle's reading)."""
        self._sharing = reader

    def sharing_on(self) -> Optional[bool]:
        """Whether community sharing is on now; None when the app wired no reader (could not tell, never "off")."""
        return None if self._sharing is None else bool(self._sharing())

    @classmethod
    def settings_now(cls, settings: Optional[Callable[[], Any]] = None) -> BlackboxConfig:
        """The settings as *settings* reads them (an app's ``Wiring.config``); a fresh wiring's reading when None —
        the same kernel read, for a caller with no app (a test, the CLI)."""
        return (settings or cls().config)()

    @classmethod
    def of(cls, app: Any) -> Wiring:
        """*app*'s wiring (``app.state.wiring``, set by ``create_app``); a route package mounted on a bare app (a
        test's) gets one made and kept there, so every package on that app still reads the same one."""
        wiring = getattr(app.state, "wiring", None)
        if wiring is None:
            wiring = app.state.wiring = cls()
        return wiring

    @property
    def liveness(self) -> NodeLiveness:
        """The probe itself (its outage state and log, for the views that show them)."""
        return self._liveness


__all__ = ["LIVENESS_TIMEOUT_SECONDS", "LIVENESS_TTL_SECONDS", "HealthNotServed", "HealthReader", "SharingReader", "Wiring"]
