"""The engine's reads about one stored finding that are not conversation text (DEC-324): the watch rule a finding
suggests (``watch.watch_suggestion``, ``GET /api/v1/findings/occurrences/{id}/watch``), and the Local graph tab's
sessions, events and threats with ids only, never conversation text (``local_graph.local_graph``,
``GET /api/v1/local-graph``, BB-134).

Usage::

    from plugins.blackbox.engine import findings
    findings.watch_suggestion(occurrence)   # a WatchSuggestion, or None for no such occurrence
    findings.local_graph(playground=False)  # a LocalGraph
"""

from __future__ import annotations

from .local_graph import DEFAULT_SESSIONS, MAX_SESSIONS, local_graph
from .watch import NOTHING, watch_suggestion

__all__ = ["DEFAULT_SESSIONS", "MAX_SESSIONS", "NOTHING", "local_graph", "watch_suggestion"]
