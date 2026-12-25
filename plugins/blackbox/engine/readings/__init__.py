"""How the engine's reads map each package's own answer onto a public record (``engine.models``): the agents, the
shields, SSH access and the freeze, a threat match. A mapper reads only the fields it names, so a package can add
fields without changing the public API.

Usage::

    agent_record(attach_row)                    # -> models.Agent (its id: agent_id(kind, target))
    shield_record(shield_status, name)          # -> models.ShieldStatus
    threat_record(ruleset_value_lookup)         # -> models.ThreatMatch
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Any, Mapping, Optional

from ...kernel import display_safety
from .. import models
from .network import exposure_record, posture_record, system_record, traffic_record

logger = logging.getLogger(__name__)

#: The kinds attach lists, as a person reads them.
AGENT_NAMES = {"hermes": "Hermes", "openclaw": "OpenClaw"}


def agent_id(kind: str, target: str) -> str:
    """A stable id for one agent target, safe in a URL path (the target is a folder): ``<kind>`` alone when it has
    no target, else ``<kind>-<12 hex of the folder's SHA-256>``."""
    return f"{kind}-{hashlib.sha256(target.encode('utf-8')).hexdigest()[:12]}" if target else kind


def agent_record(row: Mapping[str, Any]) -> models.Agent:
    kind, target = str(row.get("kind") or ""), str(row.get("target") or "")
    available = bool(row.get("available"))
    return models.Agent(id=agent_id(kind, target), name=AGENT_NAMES.get(kind, kind), installed=available,
                        protected=bool(row.get("protected")), custom=False, kind=kind, folder=target[:4096],
                        reason="" if available else str(row.get("disabled_reason") or "")[:500])


def custom_agent_record(name: str) -> models.Agent:
    """A developer's own agent bound by name (``custom_agents``): registered (``installed``), never ``protected`` —
    its checks are cooperative, not a boundary (S3); Blackbox's hooks and sandbox guard the rest."""
    return models.Agent(id=f"custom:{name}", name=name, installed=True, protected=False, custom=True, kind="custom")


#: How long a card's text may be (``dashboard.shields_routes.MAX_CARD_TEXT``: the same cap), and a claim pattern.
MAX_CARD_TEXT, MAX_CLAIM = 1000, 512
_LOCAL_PATH = re.compile(r"/[A-Za-z0-9_-]+(?:[./][A-Za-z0-9_-]+)*")


def _card_text(value: Any) -> str:
    """A card's words as the dashboard serves them: controls stripped, clamped, indicators defanged
    (``display_safety.web_safe``, the dashboard's ``safe_text``); a client escapes once when it shows them."""
    from ...kernel import display_safety
    return display_safety.web_safe(value, MAX_CARD_TEXT)


def _logo(value: Any) -> str:
    return value if isinstance(value, str) and _LOCAL_PATH.fullmatch(value) else ""   # a path on this engine, or none


def _section(section: Any) -> models.ShieldSection:
    return models.ShieldSection(title=_card_text(section.title), help=_card_text(section.help), rows=tuple(
        models.ShieldRow(icon=_card_text(row.icon), state=_card_text(row.state), text=_card_text(row.text),
                         sub=_card_text(row.sub), logo=_logo(row.logo)) for row in section.rows))


def shield_record(status: Any, name: str, shield: Any = None) -> models.ShieldStatus:
    """*status* (``shields.ShieldStatus``) and its *shield* (``shields.Shield``, for the card's description) as the
    public record — every word sanitised as the dashboard's card is; a personal option (``mode.personal``) never."""
    from ...kernel import display_safety
    mode = status.mode
    options = tuple(models.ShieldOption(name=_card_text(option), values=tuple(_card_text(value) for value in values))
                    for option, values in sorted(mode.options.items()) if option not in mode.personal)
    claims = tuple(display_safety.strip_controls(kind.identifier)[:MAX_CLAIM]
                   for kind in getattr(shield, "finding_kinds", ()) if getattr(kind, "identifier", ""))
    return models.ShieldStatus(id=status.shield_id, name=_card_text(name), enabled=bool(mode.enabled),
                               blocking=bool(status.blocking), tagline=_card_text(getattr(shield, "tagline", "")),
                               beta=bool(getattr(shield, "beta", False)), claims=claims, options=options,
                               problems=tuple(_card_text(problem) for problem in mode.problems),
                               sections=tuple(_section(section) for section in status.sections),
                               page=display_safety.local_url(f"/shields/{status.shield_id}"))


def threat_record(found: Any) -> models.ThreatMatch:
    """A match names the rule's tier (verified or community), category, severity and title; a miss names none."""
    rule = found.rule or {}
    said = {"checked": tuple(found.checked), "hint": found.hint}   # what was checked, said with a miss too
    if not found.found:
        return models.ThreatMatch(value=found.value, **said)
    tier = "community" if rule.get("source") == "community" or rule.get("tier") == "community" else "verified"
    return models.ThreatMatch(value=found.value, found=True, tier=tier, category=rule.get("category"),
                              severity=rule.get("severity"), title=rule.get("title") or rule.get("name"),
                              matches=tuple(found.matches), **said)




# -- the File Shield page (A2, §19): File Shield's typed views into the public records --------------------------------

def protected_record(item: Any) -> models.ProtectedItem:
    return models.ProtectedItem(item=item.item, kind=item.kind, exists=item.exists, hits=item.hits,
                                built_in=item.built_in, enforced=item.enforced, enforcement=item.enforcement)


def refusal_record(row: Any) -> models.FileRefusal:
    return models.FileRefusal(at=row.ts, kind=row.kind, item=row.item, path=row.path, route=row.route, agent=row.agent,
                              tool=row.tool, decision=row.decision, instance=row.instance, sub_agent=row.sub_agent)


def change_record(change: Any) -> models.FileChange:
    return models.FileChange(cursor=str(change.seq), at=change.ts, path=change.path, kind=change.kind, item=change.item,
                             scope=change.scope, program=change.program)


def sandbox_record(view: Any) -> models.SandboxStatus:
    return models.SandboxStatus(
        unavailable=view.unavailable, profile=view.profile, on_path=view.on_path, restart_note=view.restart_note,
        layers=tuple(models.SandboxLayer(layer=row.layer, enforced=row.enforced, note=row.note) for row in view.layers),
        agents=tuple(models.SandboxAgent(id=row.id, name=row.name, commands=row.commands, sandboxed=row.sandboxed,
                                         launcher=row.launcher, protection=row.protection,
                                         protection_label=row.protection_label, protection_note=row.protection_note)
                     for row in view.agents),
        coverage=tuple(models.SandboxLaunch(launch=row.launch, covered=row.covered, how=row.how) for row in view.coverage),
        apps=tuple(models.SandboxApp(id=row.id, name=row.name, installed=row.installed, note=row.note)
                   for row in view.apps))



# -- the permissions card (A2 F2, §19): File Shield's ``permissions`` view as the public record ------------------------

def _text(row: Mapping[str, Any], field: str) -> str:
    return str(row.get(field) or "")


def _shown(row: Mapping[str, Any], field: str) -> str:
    """The name with its hidden characters as their code, when the shield showed it so ("" when it holds none)."""
    return str((row.get("shown") or {}).get(field) or "")


def _named(rows: Any) -> tuple[models.NamedRule, ...]:
    return tuple(models.NamedRule(name=_text(row, "name"), why=_text(row, "why"), permission=_text(row, "permission"))
                 for row in rows or ())


def _pid(row: Mapping[str, Any]) -> Optional[int]:
    """The agent's process the tracker named, or None (a pid that is not a positive whole number is no process)."""
    pid = row.get("pid")
    return pid if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None


def _catalogue_permission(row: Mapping[str, Any]) -> models.CataloguePermission:
    return models.CataloguePermission(
        id=_text(row, "id"), name=_text(row, "name"), unlocks=_text(row, "unlocks"), when_blocked=_text(row, "when_blocked"),
        cost=_text(row, "cost"), default=_text(row, "default"), modes=tuple(map(str, row.get("modes") or ())),
        mode=_text(row, "mode"), set_here=bool(row.get("set_here")), applies=_text(row, "applies"),
        applies_line=_text(row, "applies_line"), controllable=bool(row.get("controllable", True)), note=_text(row, "note"),
        ports=bool(row.get("ports")))


def catalogue_record(view: Mapping[str, Any]) -> models.PermissionCatalogue:
    """File Shield's ``permissions`` view (one scope) as the card's record; a field the view leaves out stays empty."""
    scope = view.get("scope") or {}
    return models.PermissionCatalogue(
        scope_agent=_text(scope, "agent"), scope_project=_text(scope, "project"), scope_words=_text(scope, "words"),
        sandbox_unavailable=_text(view, "sandbox_unavailable"), loosening_note=_text(view, "loosening_note"),
        permissions=tuple(_catalogue_permission(row) for row in view.get("permissions") or ()),
        rules=tuple(models.PermissionRule(permission=_text(row, "permission"), mode=_text(row, "mode"),
                                          agent=_text(row, "agent"), project=_text(row, "project"),
                                          project_shown=_shown(row, "project"), target=_text(row, "target"),
                                          ports=tuple(int(port) for port in row.get("ports") or ()))
                    for row in view.get("rules") or ()),
        folders=tuple(models.FolderRule(path=_text(row, "path"), access=_text(row, "access"), agent=_text(row, "agent"),
                                        project=_text(row, "project"), path_shown=_shown(row, "path"),
                                        project_shown=_shown(row, "project"))
                      for row in view.get("folders") or ()),
        unread=tuple(models.UnreadRule(id=_text(row, "id"), list=_text(row, "list"), text=_text(row, "text"),
                                       why=_text(row, "why")) for row in view.get("unread") or ()),
        open_places=tuple(models.OpenPlace(path=_text(row, "path"), path_shown=_shown(row, "path"))
                          for row in view.get("open_places") or ()),
        not_closed=tuple(models.OpenPlace(path=_text(row, "path"), path_shown=_shown(row, "path"),
                                          refused=bool(row.get("refused"))) for row in view.get("not_closed") or ()),
        restart_needed=tuple(models.RestartNeeded(instance=_text(row, "instance"), agent=_text(row, "agent"),
                                                  name=_text(row, "name"), note=_text(row, "note"), pid=_pid(row))
                             for row in view.get("restart_needed") or ()),
        always_on=_named(view.get("always_on")), always_blocked=_named(view.get("always_blocked")),
        never=_named(view.get("never")), not_controllable=_named(view.get("not_controllable")),
        scope_agents=tuple(models.ScopeAgent(id=_text(row, "id"), name=_text(row, "name"),
                                             sandboxed=bool(row.get("sandboxed"))) for row in view.get("scope_agents") or ()),
        hooks_only_note=_text(view, "hooks_only_note"))



# -- the shields screen's events (§18; DEC-290, privacy review R5) --------------------------------------------------------------

#: The longest text of a shield's event served, and of its identifier: the kernel's one definition, which the
#: dashboard's own list cuts by too.
MAX_EVENT_TEXT, MAX_EVENT_IDENTIFIER = display_safety.EVENT_TEXT_CHARS, display_safety.IDENTIFIER_CHARS


def _clean(value: object, cap: int = MAX_EVENT_TEXT) -> str:
    """*value* as an event's text goes out: control and format characters stripped and the length capped (BB-135, as
    the old list cleans it: a text can never drive a terminal or a log that shows it)."""
    from ...kernel import display_safety
    return display_safety.strip_controls(str(value))[:cap]


#: How a Playground test's event says it is one (final round 2026-12-25: a test in the Trader Shield window read "In an
#: agent session, your agent tried to…", a real agent's words). The title's prefix is text; the story's is the story's
#: own HTML-safe form (a bold span), put in front of a shield's words that were written for a real agent.
TEST_TITLE_PREFIX = "Playground test: "
TEST_STORY_PREFIX = "<b>A Playground test — no real agent did this.</b> "


def shield_event_record(event: Any, shield_id: str, *, whole: bool = False, sandbox: bool = False) -> models.ShieldEvent:
    """A shield's event (``shields.ShieldEvent``) as the LIST serves it: never the person's request — ``asked`` is
    always "", and ``story`` is "" when the event holds a request (Trader Shield writes it into the sentence; R5:
    never strip a quote out of finished text). Facts and steps are the agent's own actions and Blackbox's words.
    ``event_id`` is *shield_id*'s one id for it (``shields.event_id``). *whole*: with the request and the story, for
    the gated one-event read only (``engine.conversation.shield_event``), never a list. *sandbox*: a Playground test
    (:func:`shield_event_records`): its title and story say so (:data:`TEST_TITLE_PREFIX`, :data:`TEST_STORY_PREFIX`)."""
    from ... import shields
    from ...kernel import display_safety
    session = event.session
    marked = (TEST_TITLE_PREFIX, TEST_STORY_PREFIX) if sandbox else ("", "")   # put on before the caps: a cap holds whole
    story = _clean(marked[1] + event.story) if (whole or not event.asked) and event.story else ""
    title = _clean(marked[0] + event.title)
    return models.ShieldEvent(
        at=float(event.ts), identifier=_clean(event.identifier, MAX_EVENT_IDENTIFIER), title=title,
        severity=_clean(event.severity), outcome=_clean(event.outcome), tool=_clean(event.tool), command=_clean(event.command),
        asked=_clean(event.asked) if whole else "", logo=display_safety.local_url(event.logo),
        story=story,
        session=models.ShieldEventSession(id=_clean(session.id), agent=_clean(session.agent), model=_clean(session.model),
                                          start=_clean(session.start), end=_clean(session.end), status=_clean(session.status),
                                          steps=int(session.steps)),
        what_to_do=tuple(_clean(each) for each in event.what_to_do),
        facts=tuple(models.ShieldEventFact(label=_clean(fact.label), value=_clean(fact.value), mono=bool(fact.mono))
                    for fact in event.facts),
        timeline=tuple(models.ShieldEventStep(type=_clean(step.type), at=float(step.ts), tool=_clean(step.tool),
                                              label=_clean(step.label), result=_clean(step.result),
                                              threats=tuple(_clean(each, MAX_EVENT_IDENTIFIER) for each in step.threats),
                                              threat_titles=tuple(_clean(each) for each in step.threat_titles),
                                              this=bool(step.this))
                       for step in event.timeline), event_id=shields.event_id(shield_id, event), sandbox=sandbox)


def shield_event_records(shield_id: str, *, playground: bool = False) -> tuple[models.ShieldEvent, ...]:
    """*shield_id*'s events report as a LIST serves it (:func:`shield_event_record`), newest first. *playground* (the
    owner's list while sandbox mode is on; the caller decides both): the same report read again from the sandbox's
    own logs (``audit.sandbox_run``, where the Playground's tests land) and merged in by time, each marked
    ``sandbox`` — the old page's list (``dashboard.shields_routes.events_payload``). WHY never by default: the tests
    are the person's own tries, kept out of every other reader as they are kept out of the real logs.

        shield_event_records("files", playground=True)   # -> (real, test (sandbox=True), real, ...)
    """
    from ... import audit, shields
    rows = [shield_event_record(event, shield_id) for event in shields.events(shield_id)]
    if playground:
        with audit.sandbox_run():
            rows += [shield_event_record(event, shield_id, sandbox=True) for event in shields.events(shield_id)]
        rows.sort(key=lambda row: row.at, reverse=True)
    return tuple(rows)


def meter_status(wiring: Any) -> dict[str, Any]:
    """The owner's meter fields from the process's reading (``sync.meter.shared_reader``, the one the dashboard's
    ``/api/verified-sync`` shows), through *wiring* (its config, its node probe, the compiled verified count). A reading
    that fails leaves them null (could not tell) and the rest of the status stands (review F7)."""
    from ... import ruleset, sync
    try:
        reading = sync.meter.shared_reader().reading(wiring.config, wiring.node_reachable,
                                                     lambda cfg: sync.graph_source_count(ruleset.peek(cfg), "public"))
        return meter_fields(reading)
    except Exception:   # health: allow BLE001 -- one part of the owner's status could not be read: it says so, the rest stands
        logger.warning("blackbox: the verified-sync meter could not be read for v1's threat status", exc_info=True)
        return {}


def meter_fields(reading: Any) -> dict[str, Any]:
    """The owner's verified-sync meter fields of ``ThreatStatus`` from one ``sync.meter`` reading (a ``SyncMeter``)."""
    lookups = getattr(reading, "lookups", None) or {}
    return {"downloaded_assets": reading.downloaded_assets, "compiled_assets": reading.compiled_assets,
            "graph_assets": reading.graph_assets, "downloaded_triples": reading.downloaded_triples,
            "percent_downloaded": reading.percent_downloaded, "phase_text": reading.phase_text or "",
            "lookups": models.LookupSource(state=lookups.get("state") if lookups.get("state") in models.LOOKUP_STATES else "unknown",
                                           label=str(lookups.get("label") or ""), text=str(lookups.get("text") or ""))}



#: What the node's sync probe answers until its first read lands (the node not answering yet).
_PROBE_DEFAULT = {"node_reachable": False, "catchup": {}, "subscribed": True}


def progress_fields(wiring: Any) -> dict[str, Any]:
    """The owner's tier-progress fields of ``ThreatStatus`` (``sync_progress``, ``community_version``), from
    ``sync.meter.graph_progress``: the code the dashboard's ``/api/graph-status`` reads. A ruleset whose counts cannot
    be read (the direct backend's graph down), or a probe or progress read that fails, leaves both None (could not
    tell) and the rest of the status stands (review F7)."""
    from ... import ruleset, sync
    from ...kernel import node_probe
    from ...kernel.dkg_client import DkgError
    cfg = wiring.config()
    try:
        rs = ruleset.peek(cfg)
        counts = rs.counts()
    except DkgError:
        return {"sync_progress": None, "community_version": None}
    try:
        probe = sync.meter.node_reads().get(sync.meter.SYNC_PROBE_KEY, lambda: node_probe.node_sync_probe(
            cfg, reachable=wiring.node_reachable(cfg)), _PROBE_DEFAULT, ttl=sync.meter.SYNC_PROBE_TTL_SECONDS)
        found = sync.meter.graph_progress(cfg, rs, counts, probe,
                                          still_arriving=lambda: sync.meter.verified_graph_still_arriving(cfg))
    except Exception:   # health: allow BLE001 -- one part of the owner's status could not be read: it says so, the rest stands
        logger.warning("blackbox: the graph's sync progress could not be read for v1's threat status", exc_info=True)
        return {"sync_progress": None, "community_version": None}
    tiers = found.get("sync_progress") or {}
    return {"sync_progress": models.GraphSyncProgress(public=_tier(tiers.get("public")), community=_tier(tiers.get("community"))),
            "community_version": found.get("community_version")}


def community_record(wiring: Any) -> models.CommunityStats:
    """The community page's counts (``threats.community``): ``community.page_counts`` over the process's two reads
    (``community.MEMBERSHIP_STATUS``, ``community.reports_reader``: the dashboard's, or one *wiring* makes with the
    same gates when no dashboard registered one), what the dashboard's ``/api/community-stats`` shows."""
    from ... import community, ruleset
    cfg = wiring.config()
    graph = str(getattr(cfg, "context_graph_id", "") or "")
    status = community.MEMBERSHIP_STATUS.read(cfg) if graph else None
    counts = community.page_counts(cfg, ruleset.peek(cfg), community.reports_reader(wiring.reports_reader).reports(cfg) if graph else [], status)
    return models.CommunityStats(**{name: counts[name] for name in (
        "community_threats", "corroborated_2plus", "new_today", "contributing_agents", "join_text", "admission_text",
        "sharing_enabled")})


def _tier(entry: object) -> Optional[models.TierProgress]:
    if not isinstance(entry, Mapping):
        return None
    count = entry.get("count")
    return models.TierProgress(count=count if isinstance(count, int) and not isinstance(count, bool) else 0,
                               state=str(entry.get("state") or ""), label=str(entry.get("label") or ""))


__all__ = ["AGENT_NAMES", "agent_id", "agent_record", "catalogue_record", "change_record", "custom_agent_record",
           "exposure_record", "meter_fields", "posture_record", "progress_fields", "protected_record", "refusal_record",
           "sandbox_record", "shield_event_record", "shield_event_records", "shield_record", "system_record",
           "threat_record", "traffic_record"]
