"""The Agents screen's own routes: ``GET /api/agents`` (the protected local agents and the community graph's
reporters, :func:`agents_payload`), ``GET /api/attach-targets``, ``POST /api/agents/protection`` and
``POST /api/agents/rescan``. Moved out of ``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

Usage::

    agents_routes.register(app, AgentSources(wiring, swr, node_reachable, verified_reports, runtime), rescan)
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ... import attach, audit, community
from ...kernel import constants
from .. import community_routes
from ...ruleset import browse_page
from .profiles import _profile_activity_state, _workspace_key

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AgentSources:
    """What ``GET /api/agents`` reads: the app's *wiring* (its settings and node client), the dashboard's node-read
    cache *swr* and node probe *node_reachable*, the community's *verified_reports* and the backend *runtime*
    (``background.BlackboxRuntime``)."""

    wiring: Any
    swr: Callable[..., Any]
    node_reachable: Callable[[Any], bool]
    verified_reports: Callable[[Any], list[Any]]
    runtime: Any


def agents_payload(src: AgentSources) -> Any:
    """Local protected agents (``agents``) + community-graph reporters
    (``community_agents``, see :mod:`..community.graph_stats`).

    A "protected agent" is any framework that has written findings into this
    shared blackbox home. Each is shown separately even when several share
    one node wallet, so a Hermes and an OpenClaw on one machine are two
    agents. Fail-open.
    """
    cfg = src.wiring.config()
    # Keyed by (framework, lowercased-address) so the same wallet under two
    # frameworks shows as two agents, and the same wallet+framework folds.
    found: dict[tuple, dict[str, Any]] = {}

    # This node's wallet, shared by every local framework. Live node call,
    # so served through the SWR cache.
    def _load_identity() -> Any:
        if not src.node_reachable(cfg):
            return None   # retry next poll; don't cache a "down" as empty
        try:
            ident = src.wiring.graph_client(cfg).agent_identity() or {}
            return str(ident.get("agentAddress") or ident.get("agentDid") or "")
        except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
            logger.debug("blackbox dashboard: agent identity failed: %s", exc)
            return None
    local_addr = src.swr("agent-identity", _load_identity, "") or ""

    attach_state: dict[str, list[dict[str, Any]]] = {"hermes": [], "openclaw": []}
    try:
        attach_state = attach.attach_all(dry_run=True)
    except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        logger.debug("blackbox dashboard: attach-state enumeration failed: %s", exc)
    attach_rows = attach_state.get("hermes", []) + attach_state.get("openclaw", [])
    known_local_fw = {
        str(row.get("kind") or "").lower()
        for row in attach_rows
        if row.get("target")
    }
    protected_local_fw = {
        str(row.get("kind") or "").lower()
        for row in attach_rows
        if row.get("target") and attach.is_protected(row)
    }

    # Read local evidence once, then split it by framework + workspace.
    # Legacy rows without a workspace are attributed once to the default
    # protected profile by _profile_activity_state.
    try:
        local_fw = audit.local_active_frameworks()
    except Exception:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        local_fw = []
    # KI-031: bounded reads — the logs are size-capped on disk (~an order
    # of 20k lines max after trim), so 50k covers the whole file without
    # ever inviting a hostile/huge log to occupy request memory.
    try:
        audit_rows = audit.read_audit(limit=50_000)
    except Exception:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        audit_rows = []
    counts_by_fw: dict[str, int] = {}
    try:
        finding_rows = audit.read_findings(limit=50_000)
        for row in finding_rows:
            fw = (row.get("framework") or "hermes").lower()
            counts_by_fw[fw] = counts_by_fw.get(fw, 0) + 1
    except Exception:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        finding_rows = []
    profile_state = _profile_activity_state(attach_rows, audit_rows, finding_rows)
    blackbox_runtime = src.runtime.snapshot()
    blackbox_workspace = _workspace_key(src.runtime.profile_dir())
    blackbox_host_workspace = _workspace_key(constants.hermes_home())
    if blackbox_runtime["ready"]:
        blackbox_key = ("hermes", blackbox_workspace)
        if blackbox_key in profile_state:
            # The supervised backend is direct liveness evidence for this
            # exact profile even before its next audited chat turn.
            profile_state[blackbox_key]["is_active"] = True
    for fw in local_fw:
        if fw in known_local_fw and fw not in protected_local_fw:
            continue
        key = (fw, local_addr.lower())
        found[key] = {
            "framework": fw,
            "address": local_addr or fw,
            "reports": 0,
            "findings": counts_by_fw.get(fw, 0),
            "is_local": True,
            "is_active": True,
        }

    # Community-graph agents (R0d): verified signers, never the reporter
    # field. They feed the separate `community_agents` list — a remote
    # reporter is NOT an agent connected to this Blackbox.
    reports = src.verified_reports(cfg)
    own_author = community_routes.own_reporter_author()
    own_by_framework = Counter(r.framework.lower() for r in reports if own_author and r.author == own_author)
    for (fw, _addr), row in found.items():  # local agents' own (verified) report counts
        row["reports"] = max(row.get("reports", 0), own_by_framework.get(fw, 0))
    community_out = [
        {**agent, "address": browse_page.safe_text(agent["address"], 128),
         "frameworks": [browse_page.safe_text(fw, 32) for fw in agent["frameworks"]]}
        for agent in community.community_agents(reports, own_author)
    ]

    # Attached local workspaces — one card per protected workspace, so two
    # OpenClaw profiles on one node wallet render as two agents. Local-wallet
    # entries are absorbed here so the same framework doesn't render twice.
    try:
        attached = [
            (str(row.get("kind") or "").lower(), str(row.get("target") or ""))
            for row in attach_rows
            if attach.is_protected(row) and row.get("target")
        ]
        fw_with_ws = {fw for fw, _ in attached}
        local_addr_lc = local_addr.lower()
        for k in list(found.keys()):
            fw_k, addr_k = k
            if fw_k in fw_with_ws and addr_k == local_addr_lc:
                found.pop(k, None)
        for fw, ws in attached:
            ws_name = Path(ws).name or ws
            state = profile_state.get(
                (fw, _workspace_key(ws)), {"is_active": False, "findings": 0}
            )
            key = (fw, ws.lower())
            if key in found:
                found[key]["workspace"] = ws
                found[key]["workspace_label"] = ws_name
                found[key]["is_active"] = bool(state["is_active"])
                found[key]["findings"] = int(state["findings"])
                found[key]["blackbox_host"] = (
                    fw == "hermes" and _workspace_key(ws) == blackbox_host_workspace
                )
                continue
            found[key] = {
                "framework": fw,
                "address": local_addr or fw,
                "reports": 0,
                "findings": int(state["findings"]),
                "is_local": True,
                # Protection/attachment is persistent configuration; only
                # activity from this exact workspace marks it active.
                "is_active": bool(state["is_active"]),
                "workspace": ws,
                "workspace_label": ws_name,
                # The Hermes home that loaded Agent Blackbox gets a distinct
                # UI identity; other local Hermes profiles remain separate.
                "blackbox_host": fw == "hermes" and _workspace_key(ws) == blackbox_host_workspace,
                "dashboard_managed": fw == "hermes" and _workspace_key(ws) == blackbox_workspace,
            }
    except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
        logger.debug("blackbox dashboard: attached-workspace enumeration failed: %s", exc)

    agents_out = list(found.values())
    connected_count = sum(1 for row in agents_out if row.get("is_active"))
    protected_profile_count = sum(
        1
        for row in agents_out
        if row.get("is_local") and row.get("workspace") and not row.get("is_active")
    )
    return {
        "agents": agents_out,
        "community_agents": community_out,
        "connected_count": connected_count,
        "protected_profile_count": protected_profile_count,
        "blackbox_runtime": blackbox_runtime,
    }


def register(app: Any, src: AgentSources, rescan: Any) -> None:
    """Add the Agents screen's four routes to *app*; *rescan* is the background agent sweep. *src* is kept on the app
    (``app.state.agent_sources``) for v1's ``agents.connected``, which builds the strip with :func:`agents_payload` too."""
    app.state.agent_sources = src
    from fastapi import Body
    from fastapi.responses import JSONResponse

    @app.get("/api/agents")
    def agents() -> Any:
        return agents_payload(src)

    @app.get("/api/attach-targets")
    def attach_targets() -> Any:
        """Discover local agent configs the dashboard can attach Blackbox to (``attach.agents``)."""
        return {"targets": attach.agents()}

    @app.post("/api/agents/protection")
    def save_agent_protection(payload: dict[str, Any] = Body(...)) -> Any:
        """Apply desired protection for selected targets (``attach.apply_switches``: the agents the approval gate judged)."""
        try:
            wanted = attach.switches(payload.get("targets"))   # every row read before any is applied
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc), "targets": []}, status_code=400)
        rows = attach.apply_switches(wanted)
        ok = all(row.get("ok") for row in rows) if rows else False
        return JSONResponse({"ok": ok, "targets": rows}, status_code=200 if ok else 400)

    @app.post("/api/agents/rescan")
    def rescan_agents() -> Any:
        """Force an immediate re-hook + agent-detection sweep (the manual refresh).

        Re-attaches Blackbox to every local Hermes/OpenClaw workspace
        (idempotent), so a just-installed or upgraded agent is protected and
        shown without waiting for the background rescan loop. The frontend
        re-polls ``/api/agents`` afterwards to render any new cards. Fail-open:
        never 500s the dashboard."""
        try:
            touched = rescan.once(force=True)
        except Exception as exc:  # health: allow BLE001 -- fail-open read moved as is from server.create_app (I3)
            logger.debug("blackbox dashboard: manual rescan failed: %s", exc)
            return JSONResponse({"ok": False, "error": str(exc), "attached": 0, "newly_attached": 0})
        newly = sum(
            1 for row in touched
            if row.get("ok") and row.get("target") and not row.get("already") and not row.get("error")
        )
        return {"ok": True, "attached": len(touched), "newly_attached": newly}


__all__ = ["AgentSources", "agents_payload", "register"]
