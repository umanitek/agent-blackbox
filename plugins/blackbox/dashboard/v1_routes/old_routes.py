"""The read-only view's key on the dashboard's old (non-v1) routes: only the reads listed here, reduced, and never from an
agent's process (security review AS1, Medium; DEC-332).

The browser boundary hands every GET or HEAD outside ``/api/v1/`` that carries the viewer key (``engine.viewer_token``)
to :func:`viewer_old_read` (``kernel.browser_boundary``'s ``read_token_answer`` Strategy). It answers:

* 403 ``scope_refused`` when the asking process is not a plain program: an agent's (S1's HIGH finding is recorded, as
  on v1: the agent read a key file it is refused) or one whose parents could not be read — the same check, the same
  constant-time compare and the same finding as the v1 side (``scope.resolve``);
* 403 ``read_only_view`` for every route :data:`VIEWER_OLD_READS` does not list;
* a listed route's answer, through its entry's reduction when it has one (``engine.viewer``: the ONE place the view's
  records are reduced); the owner's answer is never changed.

What is not listed stays closed to the view: the findings, the audit trail, the local activity, the settings, the
approvals, the agents and their folders, the permissions, the protected places, a shield's events, the playground and
the threat browser (its ``local`` tier is this machine's own graph). Those screens reach the view through v1, reduced,
once they move there.

Usage (``dashboard.server``)::

    session_gate.install(app, viewer_reads=v1_routes.viewer_old_read)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from ... import engine
from .. import shields_routes
from . import scope

#: A reduction of a listed read's JSON answer (``engine.viewer.old_answer`` or a card reduction through ``engine.viewer``).
Reduction = Callable[[engine.viewer.JsonValue], engine.viewer.JsonValue]


@dataclass(frozen=True)
class OldRead:
    """One old GET the view may read: its route *template* (as the app registers it) and the *reduction* its answer
    goes through (None: answered as served — a static file, or an answer that holds nothing of the person's)."""

    template: str
    reduction: Optional[Reduction] = None
    pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        parts = re.split(r"(\{[^}]+\})", self.template)
        # A ``{name:path}`` placeholder fills several segments, as its route takes them (``/sdk/core/generated/…``);
        # the route itself still serves only the exact names it lists.
        regex = "".join(("[^/]+(?:/[^/]+)*" if part.endswith(":path}") else "[^/]+") if part.startswith("{")
                        else re.escape(part) for part in parts)
        object.__setattr__(self, "pattern", re.compile(regex))


_PLACES = engine.viewer.old_answer

#: The old GETs the read-only view may read (the reviewed list: widening it is a reviewed change to
#: ``tests/plugins/test_blackbox_dashboard_viewer_old_routes.py``). Each WHY says what the answer holds.
VIEWER_OLD_READS = (
    # -- the page's static files: shipped with Blackbox, the same for every person --------------------------------
    OldRead("/"),                                  # the dashboard's shell (static/index.html)
    OldRead("/assets/{name}"),                     # the brand images (an allowlist of shipped SVGs)
    OldRead("/fonts/{name}"),                      # the self-hosted fonts (an allowlist)
    OldRead("/vendor/{name}"),                     # the vendored graph-drawing bundle (an allowlist)
    OldRead("/browser-pair.js"),                   # the pairing card every page loads first (no token in it)
    OldRead("/v1-client.js"),                      # the page's v1 client (the view's screens read v1 through it)
    OldRead("/v1-loader.js"),                      # the one loader of that client every page and script uses
    OldRead("/sdk/core/{name:path}"),              # the shared SDK core the v1 client loads (an allowlist)
    OldRead("/docs/errors/{code}"),                # the v1 error codes' help pages (read_only_view's among them)
    OldRead("/shields.js"),                        # the shields' cards and banners code
    OldRead("/playground.js"),                     # the Playground's code (its reads are not listed)
    OldRead("/model-connect.js"),                  # the model-connection card's code (its reads are not listed)
    OldRead("/agent-coverage.js"),                 # the agent-coverage bar's code
    OldRead("/agent-instances.js"),                # the agent-instance views' code
    OldRead("/agent-pages.js"),                    # the agent pages' code
    OldRead("/agent-profiles.js"),                 # the agent profiles' code
    OldRead("/approvals.js"),                      # the approval prompt's code (its reads are not listed)
    OldRead("/notifications.js"),                  # the notifications page's code (its reads are not listed)
    OldRead("/notify-allow.js"),                   # the notification-permission card's code
    OldRead("/protection.js"),                     # the protection page's code (its reads are not listed)
    OldRead("/security.js"),                       # the security page's code (its reads are not listed)
    OldRead("/permission-card.js"),                # the permissions card's code
    OldRead("/permission-card-v1.js"),             # the permissions card's v1 adapter
    OldRead("/docs"),                              # the shipped docs page's shell (its /api/docs reads are not listed)
    OldRead("/docs/assets/{name}"),                # the docs page's own files (an allowlist)
    OldRead("/notifications"),                     # the notifications page's shell
    OldRead("/protection"),                        # the protection page's shell
    OldRead("/security"),                          # the security page's shell
    # -- the shield pages' own files: each shipped in its shield's folder, found through the registry ------------
    OldRead("/shields/{shield_id}"),               # the redirect to the page's folder address
    OldRead("/shields/{shield_id}/"),              # the shield's explainer page
    OldRead("/shields/{shield_id}/content.json"),  # its prose
    OldRead("/shields/{shield_id}/graph.json"),    # its figures
    OldRead("/shields/{shield_id}/attacks.json"),  # its tested attack table (shipped rows + the shipped browser rules)
    OldRead("/shields/{shield_id}/packs/{pack_id}/logo.svg"),   # a pack's logo
    OldRead("/trader-shield"),                     # a fixed redirect to /shields/trader
    OldRead("/trader-shield/attacks.json"),        # a fixed redirect to its attack table
    OldRead("/trader-shield/graph.json"),          # a fixed redirect to its figures
    # -- the reads the read-only page still calls on load and on its polls -----------------------------------------
    # The shield cards and banners: a card lists the chosen options (the protected places, the wallets) and File
    # Shield's rows name each protected item, so each card goes through engine.viewer.shield.
    OldRead("/api/shields", shields_routes.viewer_cards),
    # The graph status poll: graph counts and sync state, but also the node's home folder and program path, and a
    # sync error can quote a path: every place-like text emptied.
    OldRead("/api/graph-status", _PLACES),
    # The verified-sync meter: the public graph's counts and the sync's phase; its sentences are emptied when one
    # names a place (a stalled store's).
    OldRead("/api/verified-sync", _PLACES),
    # The health banner (open to every local caller, OPEN_READS, but the view shows it to people who are not the
    # person): an item can name a folder (a damaged store's), emptied whole.
    OldRead("/api/health", _PLACES),
    # The community tab's statements: the shared graph's disputes, retractions and digests (any participant reads
    # them), nothing of this machine's; reduced all the same, so no text that names a place reaches the view.
    OldRead("/api/community-statements", _PLACES),
)

#: The view's refusals on the old routes (JSON, as the boundary's own).
NOT_LISTED = {"error": "read_only_view", "message": "the dashboard's read-only view does not read this"}
NOT_A_VIEWER = {"error": "scope_refused", "message": "the read-only view's key is refused from this process"}
UNREADABLE = {"error": "read_only_view", "message": "this answer could not be reduced for the read-only view"}


def listed(path: str) -> Optional[OldRead]:
    """The entry of :data:`VIEWER_OLD_READS` whose template *path* fills, or None."""
    return next((entry for entry in VIEWER_OLD_READS if entry.pattern.fullmatch(path)), None)


async def viewer_old_read(request: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
    """The answer to an old GET or HEAD carrying the viewer key (module doc): refused, or the listed route's answer
    through its reduction."""
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse

    # The process check runs on a worker thread (it reads the process table) and records S1's finding for an agent.
    caller = await run_in_threadpool(scope.resolve, request, request.app.state.change_token)
    if caller.scope != scope.VIEWER:
        return JSONResponse(NOT_A_VIEWER, status_code=403)
    entry = listed(request.url.path)
    if entry is None:
        return JSONResponse(NOT_LISTED, status_code=403)
    response = await call_next(request)
    if entry.reduction is None:
        return response
    body = b"".join([chunk async for chunk in response.body_iterator])
    try:
        answer = json.loads(body)
    except ValueError:   # not checked is not reduced: an answer the reduction can not read is refused (a HEAD's too)
        return JSONResponse(UNREADABLE, status_code=403)
    kept = {name: value for name, value in response.headers.items() if name.lower() not in ("content-length", "content-type")}
    return JSONResponse(entry.reduction(answer), status_code=response.status_code, headers=kept)


__all__ = ["NOT_A_VIEWER", "NOT_LISTED", "VIEWER_OLD_READS", "OldRead", "listed", "viewer_old_read"]
