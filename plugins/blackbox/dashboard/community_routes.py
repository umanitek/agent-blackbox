"""The dashboard's community endpoints — statistics, the reports board, statements.

Registered by :func:`.server.create_app` through :func:`register_community_routes`.
Everything comes from ONE verified community read (R0d), which the server
hands in as *community_read* (the cached :class:`..community.CommunityRead`,
stale-while-revalidate, never blocking a request). Every community-authored
string is served through ``ruleset.browse_page.safe_text``.

* ``GET /api/community-stats`` — contributing machines (``contributing_agents``), corroboration, health.
* ``GET /api/reports`` — the corroboration board + this node's outbound ledger.
* ``GET /api/community-statements`` — Refine R2: every statement the reader
  honoured, with who / when / why: disputes, curator verdicts, counted
  authors, backlog and away notices, held-back and pending counts, and R2b's
  weekly sighting digests with the per-threat heat estimate ("seen by ~N
  agents this week").
* ``GET /api/trust`` — Community Curation C10: the trust panel (:mod:`.trust_routes`).
* ``GET /api/health`` — Refine R10: the operator's health items (the SAME
  ``kernel.health`` items `blackbox status` prints; INFO never red).

It also starts the :class:`.pulse_driver.PulseDriver` with the app, so the
community pulse beats while the dashboard runs even with no browser open (KI-283).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Optional

from .. import community as _community   # the community page's counts and their reads (community.page)
from . import operator_health, trust_routes
from .lifecycle import on_shutdown, on_startup
from .pulse_driver import PulseDriver
from ..ruleset import browse_page
from .safe_payloads import sanitized_ledger


@dataclass(frozen=True)
class CommunityEndpoints:
    """The registered handlers, for callers that warm caches by calling them."""

    community_stats: Callable[[], Any]
    reports: Callable[..., Any]


VerifiedReportsRead = Callable[[Any], list[Any]]
#: The server's cached community read: cfg -> CommunityRead, or None before the first lands.
CommunityReadSource = Callable[[Any], Any]
#: Reads the Blackbox settings: the app's ``engine.Wiring.config`` (a fresh wiring's when None).
Settings = Callable[[], Any]
#: Most rows of each statement kind one response carries.
_MAX_ROWS = 200


def own_reporter_author() -> str:
    """This node's signer key, or "" before it has ever signed a report."""
    from ..kernel import reporter_key

    store = reporter_key.ReporterKeyStore()
    try:
        return store.public_key_hex() if store.path.exists() else ""
    except reporter_key.ReporterKeyError:
        return ""


def _reports_of(community_read: CommunityReadSource) -> VerifiedReportsRead:
    def verified_reports(cfg: Any) -> list[Any]:
        read = community_read(cfg)
        return list(read.reports) if read is not None else []
    return verified_reports


def effective_sharing(result: dict[str, Any]) -> dict[str, Any]:
    """*result* (a settings view, or a write result carrying one under ``settings``) with
    ``report`` as sharing really stands: the switch AND a consent in force. A switch left on
    after ``--withdraw-consent`` shows OFF, so the Settings toggle reads off and a later Save
    sends off instead of opting the operator back in."""
    from .. import community

    view = result.get("settings") if isinstance(result.get("settings"), dict) else result
    if "report" in view:
        view["report"] = bool(view["report"]) and community.consent.in_force()
    return result


def sharing_now() -> bool:
    """Whether community sharing is on as ``GET /api/settings`` shows it (:func:`effective_sharing`: the switch AND a
    consent in force) — the one reading v1's settings read serves (``engine.Wiring.sharing_on``)."""
    from ..kernel import settings
    return bool(effective_sharing({"report": settings.read_settings().get("report")})["report"])


def community_stats_payload(verified_reports: VerifiedReportsRead, settings: Optional[Settings] = None) -> Any:
    """The launch instruments: contributing agents, corroboration, health (the counts are ``community.page_counts``,
    v1's ``threats.community`` reads the same)."""
    from .. import engine, ruleset

    cfg = engine.Wiring.settings_now(settings)
    rs = ruleset.peek(cfg)
    graph = str(getattr(cfg, "context_graph_id", "") or "")   # the community lives in the verified graph's shared memory
    status = _community.MEMBERSHIP_STATUS.read(cfg) if graph else None
    counts = _community.page.page_counts(cfg, rs, verified_reports(cfg) if graph else [], status)
    ledger = sanitized_ledger(1)
    stats = {
        "configured": counts["configured"],
        "sharing_enabled": counts["sharing_enabled"],
        "paused": counts["paused"],
        "community_threats": counts["community_threats"],
        "corroborated_2plus": counts["corroborated_2plus"],
        "new_today": counts["new_today"],
        "last_refresh": counts["last_refresh"],
        "last_share": ledger[0] if ledger else None,
        # sandbox mode: every share goes to the sandbox lane and its own ledger, which the tile must
        # read too (dev node 2026-11-26: "nothing shared yet" after two accepted sandbox shares)
        "sandbox": bool(cfg.community_sandbox),
        "sandbox_last_share": next(iter(sanitized_ledger(1, sandbox=True)), None) if cfg.community_sandbox else None,
        # distinct VERIFIED signers (R0d): one key per Blackbox home, shown as machines; None = no graph
        "contributing_agents": counts["contributing_agents"],
        # which graph this node joined and whether it is connected yet (2026-10-12: a new
        # install saw "some community graph" and a "not authorized" log line with no explanation)
        "graph": browse_page.safe_text(graph.rsplit("/", 1)[-1], 80) if graph else None,
        "graph_id": browse_page.safe_text(graph, 200) if graph else None,
        "join_state": counts["join_state"],
        "join_text": counts["join_text"],
        # has the graph's owner admitted this node (2026-10-21: the founder asked for a
        # check mark — a member waiting for approval has its warnings silently dropped)
        "admission": counts["admission"],
        "admission_text": counts["admission_text"],
    }

    return stats


def reports_payload(verified_reports: VerifiedReportsRead, limit: int, settings: Optional[Settings] = None) -> Any:
    """The community corroboration board + this node's outbound ledger."""
    from .. import community, engine, ruleset

    # B7 (KI-006): the dead code lives — community corroboration board,
    # served from the community's shared memory, plus this node's own outbound
    # ledger so 'what did I contribute' is one call.
    cfg = engine.Wiring.settings_now(settings)
    if not getattr(cfg, "context_graph_id", ""):
        return {
            "reports": [],
            "sharing_enabled": community.consent.sharing_on(cfg),
            "outbound": sanitized_ledger(limit),
        }

    # R10: each outbound row carries the threat's current local stage + reason (what happened to my report).
    compiled = ruleset.peek(cfg).community
    outbound = []
    for row in sanitized_ledger(limit):
        rule = compiled.get(row["identifier"]) or {}
        outbound.append({**row, "stage": browse_page.safe_text(rule.get("stage"), 16), "stage_reason": browse_page.safe_text(rule.get("stageReason"), 200)})
    # Most-reported threats by distinct VERIFIED signers (R0d).
    board = [
        {"identifier": browse_page.safe_identifier(t["identifier"]), "reporters": t["reporters"], "severity": browse_page.safe_text(t["severity"], 16)}
        for t in community.most_reported_threats(verified_reports(cfg), limit)
    ]
    return {
        "reports": board,
        "sharing_enabled": community.consent.sharing_on(cfg),
        "outbound": outbound,
    }


def community_statements_payload(community_read: CommunityReadSource, settings: Optional[Settings] = None) -> dict[str, Any]:
    """Refine R2: the statements the reader honoured, with who / when / why."""
    from .. import engine

    cfg = engine.Wiring.settings_now(settings)
    if not getattr(cfg, "context_graph_id", ""):
        return {"configured": False}
    read = community_read(cfg)
    if read is None:
        return {"configured": True, "available": False}
    return {
        "configured": True,
        "available": True,
        "disputes": [{"identifier": browse_page.safe_identifier(d.identifier), "who": browse_page.safe_text(d.reporter, 64),
                      "signer": browse_page.safe_text(d.author[:16], 16), "when": browse_page.safe_text(d.day, 16),
                      "why": browse_page.safe_text(d.reason, 32)} for d in read.disputes[:_MAX_ROWS]],
        "retractions": [{"identifier": browse_page.safe_identifier(r.identifier), "who": browse_page.safe_text(r.reporter, 64),
                         "signer": browse_page.safe_text(r.author[:16], 16), "when": browse_page.safe_text(r.day, 16)}
                        for r in read.retractions[:_MAX_ROWS]],
        "digests": [{"who": browse_page.safe_text(d.reporter, 64), "signer": browse_page.safe_text(d.author[:16], 16), "week": browse_page.safe_text(d.week, 12),
                     "threats": len(d.entries), "counted": read.curator.is_counted(d.author)}
                    for d in read.digests[:_MAX_ROWS]],
        "heat": [{"identifier": browse_page.safe_identifier(h.identifier), "week": browse_page.safe_text(h.week, 12), "agents": h.agents,
                  "digests": h.digests} for h in sorted(read.heat.values(), key=lambda h: -h.agents)[:_MAX_ROWS]],
        "held_back": int(read.held_back),
        "pending_tombstones": int(read.pending_tombstones),
        "curator": _curator_payload(read.curator),
    }


def _curator_payload(view: Any) -> dict[str, Any]:
    if view.manifest is None:
        return {"trusted": False}
    manifest = view.manifest
    return {
        "trusted": True,
        "manifest": {"root_epoch": manifest.root_epoch, "version": manifest.version,
                     "keys": len(manifest.curator_keys), "threshold": manifest.threshold},
        "verdicts": [{"identifier": browse_page.safe_identifier(identifier), "verdict": record.kind.value.split(".", 1)[1],
                      "when": browse_page.safe_text(record.day, 16), "why": browse_page.safe_text(record.field("reason"), 32),
                      "keys": len(record.signers)} for identifier, record in list(view.verdicts.items())[:_MAX_ROWS]],
        "counted_authors": [{"address": browse_page.safe_text(a.address, 64), "class": a.author_class, "org": browse_page.safe_text(a.org, 64),
                             "expires": a.expires} for a in list(view.counted.values())[:_MAX_ROWS]],
        "backlog": ({"lanes": browse_page.safe_text(view.backlog.field("lanes"), 16), "until": browse_page.safe_text(view.backlog.field("until"), 16)}
                    if view.backlog else None),
        "away": [{"key": browse_page.safe_text(r.field("key")[:16], 16), "from": browse_page.safe_text(r.field("from"), 16),
                  "until": browse_page.safe_text(r.field("until"), 16)} for r in view.away[:_MAX_ROWS]],
    }


def _envelope_proof(signed_text: str) -> dict[str, Any]:
    """What a signed statement proves, read from the statement itself: the signer's
    key, the record fingerprint (sha256 of exactly the signed bytes — anyone can
    recompute it), the network and graph the signature is bound to, the signed day.
    Empty when *signed_text* is not a readable envelope."""
    from ..kernel import signing

    envelope = signing.from_text(signed_text or "")
    if envelope is None or not envelope.signatures:
        return {}
    return {"signer": "ed25519:" + browse_page.safe_text(envelope.signatures[0].signer, 80),
            "fingerprint": "sha256:" + signing.content_id(envelope),
            "network": browse_page.safe_text(envelope.environment, 80), "graph": browse_page.safe_text(envelope.graph, 200),
            "day": browse_page.safe_text(envelope.payload.get("day"), 16), "schema": int(envelope.schema_version)}


def _node_network(cfg: Any) -> dict[str, str]:
    """This node's DKG network: its id and readable name ("DKG V10 Base Mainnet"), so a
    proof can say "this node's network" instead of a hash. Empty when the node is down."""
    from .. import engine
    try:
        status = engine.Wiring().graph_client(cfg).status(timeout=2.0)
    except Exception:   # fail open: the proof still shows the raw network id
        return {}
    return {"id": str(status.get("networkId") or ""),
            "name": browse_page.safe_text(status.get("networkName") or status.get("networkConfig"), 80)}


def _named(proof: dict[str, Any], network: dict[str, str]) -> dict[str, Any]:
    """*proof* with ``network_name`` set when it is bound to this node's network."""
    if proof and network.get("id") and proof.get("network") == network["id"]:
        return {**proof, "network_name": network.get("name") or "", "this_network": True}
    return {**proof, "this_network": False} if proof else proof


def threat_proof_payload(identifier: str, tier: str, verified_reports: VerifiedReportsRead,
                         settings: Optional[Settings] = None) -> dict[str, Any]:
    """The proof behind one threat (threat profiles, 2026-10-12).

    ``community``: every VERIFIED report of *identifier* this node holds — each
    one's signer key, reporter address, record fingerprint, network/graph binding
    and signed day (a forged or altered report never gets here: the reader drops
    it before counting) — plus whether the reports count toward confirmation.
    ``local``: whether this node shared the threat, when and with what outcome
    (the share ledger), and the proof of the report it signed (its keep-alive copy).
    """
    from .. import audit, community, engine, ruleset
    from ..kernel import reporter_key

    cfg = engine.Wiring.settings_now(settings)
    network = _node_network(cfg)
    out: dict[str, Any] = {"identifier": browse_page.safe_identifier(identifier), "tier": tier}
    if tier == "community":
        reports = [r for r in verified_reports(cfg) if r.identifier == identifier]
        out["reports"] = [{**_named(_envelope_proof(r.signed), network), "reporter": browse_page.safe_text(r.reporter, 64),
                           "verified": True} for r in reports]
        rule = (getattr(ruleset.peek(cfg), "community", {}) or {}).get(identifier) or {}
        out["counted"] = browse_page.safe_text(rule.get("counted"), 8)
        out["unlisted"] = browse_page.safe_text(rule.get("unlistedReporters"), 8)
        out["disputed"] = browse_page.safe_text(rule.get("disputed"), 8)
        return out
    shares = [row for row in audit.read_share_ledger(limit=500) if row.get("identifier") == identifier]
    out["shares"] = [{"ts": browse_page.safe_text(row.get("ts"), 32), "outcome": browse_page.safe_text(row.get("outcome") or
                      ("accepted" if row.get("ok") else "failed"), 32)} for row in shares[:5]]
    live = next((report for report in community.keep_alive.LiveReportStore().all() if report.identifier == identifier), None)
    signed = next((q.get("object", "") for q in (live.quads if live else ()) if q.get("predicate", "").endswith("signedStatement")), "")
    out["report"] = _named(_envelope_proof(json.loads(signed) if signed.startswith('"') else signed) if signed else {}, network)
    store = reporter_key.ReporterKeyStore()
    out["own_key"] = ("ed25519:" + store.public_key_hex()) if store.path.exists() else ""
    return out


def register_community_routes(app: Any, *, community_read: CommunityReadSource,
                              node_reachable: Optional[Callable[[Any], bool]] = None,
                              pulse_driver: Optional[PulseDriver] = None) -> CommunityEndpoints:
    """Add the community endpoints to *app* (a FastAPI app) and run the community
    pulse for the app's lifetime (*pulse_driver*, default a real one — KI-283);
    returns the endpoint handlers."""
    from fastapi import Query

    from .. import approvals, community, engine
    approvals.SECTION_JUDGES[community.consent.SHARING_KEY] = approvals.privacy(community.consent.sharing_weakening)   # consent is the person's
    verified_reports = _reports_of(community_read)
    reachable = node_reachable or (lambda cfg: True)
    wiring = engine.Wiring.of(app)
    settings = wiring.config   # the app's settings reader (I2)

    def health_now() -> tuple[list[Any], Optional[float]]:
        items, inputs = operator_health.reading(community_read, reachable, settings)
        return items, inputs.ruleset_age_s
    wiring.serve_health(health_now)   # the engine's v1 overview serves these same items (never a second reader)
    wiring.serve_sharing(sharing_now)   # v1's settings read says sharing as the Settings toggle reads it (read only)
    driver = pulse_driver or PulseDriver(settings=settings)
    on_startup(app)(driver.start)
    on_shutdown(app)(driver.stop)

    @app.get("/api/health")
    def health_items() -> Any:
        return operator_health.health_payload(community_read, reachable, settings)

    @app.get("/api/community-stats")
    def community_stats() -> Any:
        return community_stats_payload(verified_reports, settings)

    @app.get("/api/reports")
    def reports(limit: int = Query(50, ge=1, le=200)) -> Any:
        return reports_payload(verified_reports, limit, settings)

    @app.get("/api/threat-proof")
    def threat_proof(identifier: str = Query(..., min_length=1), tier: str = Query("community")) -> Any:
        return threat_proof_payload(identifier, "community" if tier == "community" else "local", verified_reports, settings)

    @app.get("/api/community-statements")
    def community_statements() -> Any:
        return community_statements_payload(community_read, settings)

    trust_routes.register_trust_routes(app, community_read=community_read)   # Community Curation C10: GET /api/trust
    return CommunityEndpoints(community_stats=community_stats, reports=reports)
