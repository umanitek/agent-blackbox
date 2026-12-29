"""Health's word on a verified-graph sync that stopped before the graph was complete (FIX-0603).

Linux round (BB-LINUX-041): on a 4-CPU machine the first sync outlasted its wait, the retry
failed, and health still said "ok - nothing to do" while the graph was incomplete. The sync's own
record (``sync.state``) said so; nothing read it. :func:`alarms` turns that record's reason into
one ACTION item, gone once a sync finishes. While the first sync is still loading (no rules yet)
the empty-ruleset item already says it, so this one stays out. A first download still arriving
beside rules that already loaded is said too, as INFO: status read "ok - nothing to do" at 164 of
about 2,800 assets while lookups could not tell (BB-200).

Usage::

    alarms("ran out of time before the graph was complete", first_sync="")   # [("action", …, …)]
    alarms("", first_sync="", first_download=True)                         # [("info", …, …)]
    alarms("", first_sync="")                                              # []
"""

from __future__ import annotations


def alarms(problem: str, *, first_sync: str = "", first_download: bool = False) -> list[tuple[str, str, str]]:
    """``(class, message, what to do)`` for an unfinished sync *problem* (left out while the first sync is still
    loading: *first_sync* "running" / "starting"), else for a *first_download* not complete yet, else []."""
    if not problem or first_sync in ("running", "starting"):
        return [("info", "the verified threat graph's first download is not complete: a package it has no record for "
                 "yet is not checked (Block mode holds it)",
                 "nothing to do while it goes on; after a restart that can take up to an hour: `blackbox sync` starts it sooner")] if first_download else []
    return [("action", f"the verified threat graph's sync did not finish: {problem}",
             "checks use the verified rules loaded so far; Blackbox tries again at the next sync — "
             "if this stays, run `blackbox sync --wait` and check the DKG node is running")]
