"""What the root helper's network plan knows of the threat graph, read beside the helper's requests, never inside one.

WHY (BB-373): the plan carries the person's own protection — a remote lock, a blocked address, SSH lockdown — with the
graph's lists. Built inside the request, it waited for three graph readings that are slow exactly while the graph
catches up: the verified lists' read (up to ``network_lists.WAIT_SECONDS``, longer than the helper waits), the saved
rules' reload and the sync meter's node question. The helper then got no plan at all: on a new install a lock pressed
on the page did not reach the firewall for 16 minutes. Protection never waits behind the graph.

:meth:`PlanGraph.now` answers at once with the last reading and has the next one done on a daemon thread of its own (a
stuck reading never holds the process's exit). Before the first reading, and after one that failed, the graph is not
``synced``: the plan then says ``keep_verified``, so the helper keeps the lists it last applied.

Usage::

    graph = PlanGraph(ruleset.network_indicators, sync_meter.current_state)   # one per process
    graph.now()          # GraphReading(lists=<NetworkIndicators or None>, synced=True)
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Optional

from ...shields import GraphReading

logger = logging.getLogger(__name__)

#: How long one reading is used before the next is started. WHY a pause: while the graph arrives each reading builds the
#: lists again (5–8 s of CPU at 1.16 M names), and a helper that watches asks every 3 s. It delays only the graph's own
#: new entries, never a change the person makes: that is in the next plan.
READ_EVERY_SECONDS = 15.0


class PlanGraph:
    """The last :class:`~....shields.GraphReading`, kept fresh in the background: one reading at a time.

    *read_lists* may wait as long as it needs; *sync_state* is the sync meter's word (only ``synced`` counts as done).
    """

    def __init__(self, read_lists: Callable[[], Optional[Any]], sync_state: Callable[[], str],
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._read_lists, self._sync_state, self._clock = read_lists, sync_state, clock
        self._lock = threading.Lock()   # held only to swap values, never while reading
        self._reading = GraphReading(lists=None, synced=False)
        self._read_at: Optional[float] = None
        self._running = False

    def now(self) -> GraphReading:
        """The last reading, at once; starts the next one when it is due and none is running."""
        with self._lock:
            due = self._read_at is None or self._clock() - self._read_at >= READ_EVERY_SECONDS
            start = due and not self._running
            self._running = self._running or start
            reading = self._reading
        if start:
            self._start()
        return reading

    def _start(self) -> None:
        try:
            threading.Thread(target=self._read, name="blackbox-plan-graph", daemon=True).start()
        except RuntimeError:   # no thread to be had now: the next ask tries again, the plan still goes out
            logger.warning("blackbox: could not start reading the threat graph for the helper's plan", exc_info=True)
            with self._lock:
                self._running = False

    def _read(self) -> None:
        lists, synced = None, False
        try:
            lists = self._read_lists()
            synced = self._sync_state() == "synced"   # asked after the lists: "synced" is then true of what was read
        except Exception:   # health: allow BLE001 -- whatever failed, the plan keeps its last lists and says they are not whole
            logger.warning("blackbox: the threat graph could not be read for the helper's plan", exc_info=True)
            lists = lists if lists is not None else self._reading.lists
        with self._lock:
            self._reading = GraphReading(lists=lists, synced=synced)
            self._read_at = self._clock()
            self._running = False


__all__ = ["READ_EVERY_SECONDS", "PlanGraph"]
