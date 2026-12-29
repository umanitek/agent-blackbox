"""The ``Engine``: the one object the v1 handlers (and later the CLI) use over the existing packages.

Usage::

    engine = Engine(home=constants.blackbox_home(), port=bound_port)   # the port the server BOUND (J15)
    engine.health(instance_id=iid, key=key, nonce=n)                   # -> models.Health (signed when a nonce came)
    engine.check(models.CheckRequest(tool="bash", args={...}), agent="openclaw")   # -> models.Verdict
    engine.findings_recent(limit=20, cursor=None, agent=None)                       # -> Page[models.Finding]
    engine.activity_recent(limit=20, cursor=None)                                   # -> Page[models.ActivityEntry]
    engine.overview()                                                               # -> models.Overview
    engine.threat_status(); engine.threat_lookup("evil.example"); engine.start_sync()   # -> ThreatStatus / ThreatMatch / Job
    engine.agents(); engine.start_rescan(); engine.shields(); engine.shield("file-shield")
    engine.ssh_access(); engine.freeze(); engine.job(job_id)
    engine.asks / engine.configuration: the permissions, asks and held changes; the settings and each agent's protection
    engine.network / engine.notifications: the Network Shield page; the notifications feed, lease and notifier

Pattern: Facade. Each method calls ONE existing package entry (``guard``, ``audit``) and returns the
public records, so a handler never sees an internal shape. It keeps no copy of the settings (they change
while the engine runs; each call reads them through its package, as today). WHY the packages are imported
inside the methods: ``engine`` is imported to read the contract (spec generation, the drift tests), and
that must not load the guard. A failure is raised to the caller, never turned into an allow here: the
handler answers an error and the client's fail-open policy decides (design §4.8).
"""

from __future__ import annotations

import dataclasses
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Generic, Optional, TypeVar

from ..kernel import agent_hosts
from ..kernel.query_values import page_offset
from . import activity, asks, configuration, instances, models, network, notifications, readings, threat_rules
from .file_page import FilePage
from .jobs import JobBook
from .overview import read as read_overview
from .proof import sign_proof
from .verdicts import agent_view, to_finding, to_verdict
from .wiring import Wiring

if TYPE_CHECKING:   # imported lazily inside the methods
    from .. import audit

API = "v1"
#: The most findings one page holds, and the most rows read to filter one agent's own.
MAX_PAGE, MAX_SCAN = 200, 5000
#: The longest an events read waits for the next event, and how often it looks (the log's head changes).
MAX_WAIT_SECONDS, WAIT_STEP_SECONDS = 25.0, 0.2
#: How long a sync job watches a sync another caller (the dashboard's loop) started, at most, and how often it looks.
SYNC_WATCH_SECONDS, SYNC_WATCH_STEP_SECONDS = 4 * 3600.0, 2.0
Item = TypeVar("Item")


@dataclass(frozen=True)
class Page(Generic[Item]):
    """One page of a list: its items and where the next page starts (None: there is none)."""

    items: tuple[Item, ...]
    next_cursor: Optional[str] = None
    #: How many there are in all, when the engine can tell exactly (the owner's findings); None otherwise.
    total: Optional[int] = None


def _event(row: dict) -> models.Event:
    return models.Event(cursor=str(row["cursor"]), kind=str(row["kind"]), at=float(row.get("at") or 0.0),
                        ref=str(row.get("ref") or ""), summary=str(row.get("summary") or ""),
                        gap_from=row.get("gap_from"), gap_to=row.get("gap_to"), outcome=str(row.get("outcome") or ""))


def _own(row: audit.FindingRow, agent: str, instance: str) -> bool:
    """A finding row is the asking agent's own only when it is its INSTANCE's (security review U1: never every instance of its
    type); an instance that could not be told owns nothing."""
    return bool(instance) and row.framework == agent and \
        agent_hosts.instance_key(row.framework, row.session_id or "") == instance


class Engine(FilePage):
    """The engine's front. *home* is the Blackbox home it serves (named in its health answer); *port* is the
    port its server BOUND — the one its proofs sign, never a port a request names (security review J15: a proof for a
    port taken from the request would let a relay on another port pass)."""

    #: The permissions, asks and held changes (``engine/asks.py``): ``engine.asks.permissions(agent)`` and the rest.
    asks = asks
    #: The Network Shield page's reads and writes (``engine/network.py``, A4): ``engine.network.traffic()`` and the rest.
    network = network
    #: The notifications feed, the delivery lease, the delivered cursor and the notifier (``engine/notifications``).
    notifications = notifications
    #: The protection settings and each agent's protection (``engine/configuration.py``).
    configuration = configuration

    def __init__(self, home: Path, *, port: int, wiring: Optional[Wiring] = None):
        self.home, self.port = Path(home), int(port)
        self.jobs = JobBook()
        #: The settings, the node's clients and the one node probe of this run (``engine.wiring``, I2): the app's own
        #: when the dashboard hands it over, so its routes and the engine read the same.
        self.wiring = wiring or Wiring()

    def health(self, *, instance_id: str, key: str, nonce: str = "") -> models.Health:
        """The coarse health; with *nonce*, signed with the owner *key* for this engine's bound port."""
        from ..kernel import constants
        return models.Health(state="on", api=API, engine_version=constants.__version__, home=str(self.home),
                             instance_id=instance_id,
                             proof=sign_proof(key, nonce, self.port, instance_id) if nonce else None)

    def check(self, request: models.CheckRequest, *, agent: str = "", owner_view: bool = False,
              own_cwd: Optional[str] = None) -> models.Verdict:
        """Judge one action with the same checks every agent gets, for the asking *agent* — judge only, as for any caller
        that is not the agent's own hook (``guard.caller_verdict``). The folder: the request's for the owner
        (*owner_view*) and for code in this process (*own_cwd* None); for a caller over the route (v1 passes its
        process's folder, "" when not known), that folder narrowed to the request's only inside it. Its findings are the
        owner's whole view only with *owner_view*; any other caller gets ``verdicts.agent_view`` (no rule id; no
        conversation text from a prompt finding). The safe side is the default."""
        from .. import guard
        verdict = to_verdict(guard.caller_verdict(request.tool, dict(request.args), asked_cwd=request.cwd,
                                                  own_cwd=own_cwd or "", agent=agent,
                                                  trusted_folder=owner_view or own_cwd is None))
        if owner_view:
            return verdict
        return dataclasses.replace(verdict, findings=tuple(agent_view(found) for found in verdict.findings))

    def findings_recent(self, *, limit: int = 20, cursor: Optional[str] = None, agent: Optional[str] = None,
                        instance: str = "") -> Page[models.Finding]:
        """Findings newest first; for an *agent*, only the rows it made (looked for in the newest
        :data:`MAX_SCAN`), with no rule id."""
        from .. import audit
        limit, offset = max(1, min(int(limit), MAX_PAGE)), page_offset(cursor)
        if agent is None:
            rows = [audit.FindingRow.of(row) for row in audit.read_findings(limit=limit + 1, offset=offset)]
        else:
            rows = [row for row in map(audit.FindingRow.of, audit.read_findings(limit=MAX_SCAN, offset=0))
                    if _own(row, agent, instance)]
            rows = rows[offset:offset + limit + 1]
        more = len(rows) > limit
        items = tuple(to_finding(row) for row in rows[:limit])
        if agent is not None:   # an agent's view: no rule (S6), no conversation text from a prompt finding (privacy review, 5)
            items = tuple(agent_view(item) for item in items)
        # The owner's total is the audit's own count (the dashboard's stat); an agent's view scans a window, so it has
        # no exact total and gives none.
        return Page(items, str(offset + limit) if more else None, audit.count_findings() if agent is None else None)

    def activity_recent(self, *, limit: int = 20, cursor: Optional[str] = None) -> Page[models.ActivityEntry]:
        """The activity trail newest first, the owner's, with its total (``engine.activity`` over ``audit.read_audit``,
        the dashboard's own reader)."""
        return Page(*activity.recent(limit, cursor))

    def overview(self) -> models.Overview:
        """The owner's overview (``engine.overview``: today's checked actions, the enforcer, the health items)."""
        return read_overview(self.wiring)

    def events_after(self, *, cursor: str = "", kinds: tuple[str, ...] = (), wait: float = 0.0,
                     agent: Optional[str] = None, instance: str = "") -> Page[models.Event]:
        """The events after *cursor* (``kernel.event_log``: a gap first when its place is gone); with *wait*, up to
        that many seconds (at most :data:`MAX_WAIT_SECONDS`) for the next when there is none. *agent*: only its own."""
        from ..kernel import event_log
        seen = event_log.stamp()   # before the read: an event that comes right after it must end the wait
        page = event_log.after(cursor, kinds=kinds, agent=agent, instance=None if agent is None else instance)
        if not page.items and cursor != "now" and wait > 0:
            deadline, pause = time.monotonic() + min(wait, MAX_WAIT_SECONDS), threading.Event()
            while time.monotonic() < deadline and event_log.stamp() == seen:
                pause.wait(WAIT_STEP_SECONDS)
            page = event_log.after(cursor, kinds=kinds, agent=agent, instance=None if agent is None else instance)
        return Page(tuple(_event(row) for row in page.items), page.next_cursor)

    def finding(self, finding_id: str, *, agent: Optional[str] = None, instance: str = "") -> Optional[models.Finding]:
        """One finding by its id (an agent: only its own, with no rule id); None when there is none."""
        from .. import audit
        for row in map(audit.FindingRow.of, audit.read_findings(limit=MAX_SCAN, offset=0)):
            if row.identifier == finding_id and (agent is None or _own(row, agent, instance)):
                found = to_finding(row)
                return agent_view(found) if agent is not None else found
        return None

    def threat_status(self, *, owner_view: bool = False) -> models.ThreatStatus:
        """How current the local threat graph is (``sync.threat_status``: only a finished sync is synced). With
        *owner_view* also the verified-sync meter: the process's reading (``sync.meter.shared_reader``, the one the
        dashboard's ``/api/verified-sync`` shows), never read for anyone else."""
        from .. import ruleset, sync
        from ..kernel.config import load_blackbox_config
        status = sync.threat_status(load_blackbox_config(), ruleset)
        found = models.ThreatStatus(state=status.state, verified_rules=status.verified_rules,
                                    community_rules=status.community_rules, last_sync=status.last_sync)
        if not owner_view:
            return found
        return dataclasses.replace(found, **readings.meter_status(self.wiring), **readings.progress_fields(self.wiring))

    def threat_browse(self, tier: str, *, limit: int, offset: int, search: str = "", category: str = "", ecosystem: str = "") -> models.GraphPage:
        """One page of a threat-graph tier (``engine.threat_rules.browse``: the dashboard's own graph page)."""
        return threat_rules.browse(self.wiring, tier, limit=limit, offset=offset, search=search, category=category, ecosystem=ecosystem)

    def community_page(self) -> models.CommunityStats:
        """The community page's counts (``readings.community_record``: the dashboard's own numbers)."""
        return readings.community_record(self.wiring)

    def threat_lookup(self, value: str) -> models.ThreatMatch:
        """What the threat graph says about one exact *value* (``ruleset.lookup_value``). A lookup that could not
        tell raises :class:`LookupError` (the handler answers ``graph_unavailable``), never a clean answer; its
        ``ruleset.UnreadableValue`` when no check covers the value itself (``invalid_request``)."""
        from .. import ruleset
        found = ruleset.lookup_value(value)
        if found.unreadable:
            raise ruleset.UnreadableValue(found.reason)
        if found.outcome == "could-not-tell":
            raise LookupError(found.reason or "the threat graph could not be asked")
        return readings.threat_record(found)

    def threat_rule(self, identifier: str) -> Optional[models.ThreatRule]:
        """One verified rule by its *identifier* (``engine.threat_rules``); None when the graph does not list it."""
        return threat_rules.rule(self.wiring, identifier)

    def start_sync(self) -> models.Job:
        """Bring the local graph up to date (``sync.run_once``) as a job. When another caller's sync runs, the job
        watches that one until it ends. A job that ends while the first download is still arriving is not ``done``
        but ``graph_unavailable``, as a lookup answers then (BB-190, LES-159)."""
        from .. import ruleset, sync
        from ..kernel.config import load_blackbox_config

        def work() -> Optional[str]:
            self.jobs.report(None, "bringing the local threat graph up to date")
            cfg = load_blackbox_config()
            result = sync.run_once(lambda: cfg, ruleset)
            if result.get("busy"):
                self.jobs.report(None, "another sync is running; waiting for it to end")
                deadline, pause = time.monotonic() + SYNC_WATCH_SECONDS, threading.Event()
                while sync.background.LOCK.locked() and time.monotonic() < deadline:
                    pause.wait(SYNC_WATCH_STEP_SECONDS)
                if sync.background.LOCK.locked():
                    return "engine_unavailable"
            elif not result.get("ok"):
                return "graph_unavailable"
            return "graph_unavailable" if ruleset.live.first_load.still_loading(cfg.context_graph_id) else None
        return self.jobs.start("threats.sync", work, one_at_a_time=True)

    def agents(self) -> tuple[models.Agent, ...]:
        """The agents Blackbox can attach to and whether each is protected (``attach.agents``)."""
        from .. import attach
        from . import custom_agents
        return (tuple(readings.agent_record(row) for row in attach.agents())
                + tuple(readings.custom_agent_record(name) for name in sorted(custom_agents.bound())))

    def agent_instances(self, *, state: str = "live", limit: int = 20, cursor: Optional[str] = None,
                        agent: Optional[str] = None, instance: str = "", wait: float = 0.0, owner: bool = False,
                        filters: instances.HistoryFilters = instances.HistoryFilters()) -> Page[models.AgentInstance]:
        """The agent sessions running now (*state* "live": the page's cursor is the view's, for a long-poll *wait*) or
        ended ("ended", newest first, a page at a time, narrowed by *filters*: ``instances.BadFilter`` for an unknown
        agent or outcome); an *agent* sees only its own *instance* (U1), the *owner* alone its own fields (BB2)."""
        if state == "ended":
            items, following = instances.ended(limit, cursor, agent, instance, filters, owner)
            return Page(items, following)
        items, view = instances.live(agent, instance, cursor or "", wait, owner)
        return Page(items, view or None)

    def agent_actions(self, instance_id: str, *, limit: int = 50, cursor: Optional[str] = None,
                      agent: Optional[str] = None, instance: str = "") -> Optional[Page[models.AgentAction]]:
        """An instance's timeline, a page at a time, never a prompt's text; None when it is not there or not the
        asking agent's."""
        found = instances.actions(instance_id, agent, instance, limit, cursor)
        return Page(*found) if found is not None else None

    def agent_profiles(self) -> tuple[models.AgentProfile, ...]:
        """Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running."""
        return instances.profiles()

    def agent_process(self, pid: int) -> models.AgentProcess:
        """One process: whose agent session it is, its program, code signer and sandbox."""
        return instances.process(pid)

    def agent_instance(self, instance_id: str, *, agent: Optional[str] = None,
                       instance: str = "", owner: bool = False) -> Optional[models.AgentInstance]:
        """One agent session or sub-agent; None when there is none or it is not the asking agent's."""
        return instances.one(instance_id, agent, instance, owner)

    def agent_history_facets(self, kind: str = "session") -> models.AgentHistoryFacets:
        """The agents and projects a history view of *kind* offers (``instances.BadFilter`` for an unknown kind)."""
        return instances.history_facets(kind)

    def agent_profile(self, agent: str, home: str, project: str = "") -> Optional[models.AgentProfileDetail]:
        """What one agent profile runs under, from the real files; None for one Blackbox does not know."""
        return instances.profile(agent, home, project)

    def agent_coverage(self) -> tuple[models.AgentCoverage, ...]:
        """Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session."""
        return instances.coverage()

    def agents_map(self) -> Optional[models.AgentMap]:
        """The agents map behind "What Blackbox protects" (``Wiring.agents_map``); None when this run wired none."""
        return self.wiring.agents_map()

    def agent_unprotected(self) -> tuple[models.AgentUnprotectedRun, ...]:
        """Each agent process running now with no Blackbox session."""
        return instances.unprotected()

    def start_rescan(self) -> models.Job:
        """Look for agents again and attach the new ones (``attach.AgentRescan``, one forced round), as a job."""
        from .. import attach

        def work() -> Optional[str]:
            self.jobs.report(None, "looking for agents to protect")
            attach.AgentRescan(stopped=lambda: False).once(force=True)
            return None
        return self.jobs.start("agents.rescan", work)

    def shields(self) -> tuple[models.ShieldStatus, ...]:
        """Every shield and whether it is on (``shields.statuses``, one snapshot)."""
        from .. import shields
        return tuple(readings.shield_record(status, shields.shield_name(status.shield_id), shields.get(status.shield_id))
                     for status in shields.statuses())

    def shield_events(self, shield_id: str, *, playground: bool = False) -> Optional[tuple[models.ShieldEvent, ...]]:
        """A shield's local events report, newest first, as the list serves it (no request: ``readings``); None for an
        unknown shield. *playground* (the owner's list only): with the Playground's tests, marked, while sandbox mode is on."""
        from .. import shields
        if shields.get(shield_id) is None:
            return None
        return readings.shield_event_records(shield_id, playground=self.playground_shown(owner=playground))

    def playground_shown(self, *, owner: bool) -> bool:
        """Whether a read serves the Playground's tests: the *owner*'s only, and only while sandbox mode is on."""
        return owner and self.wiring.config().community_sandbox

    def shield(self, shield_id: str) -> Optional[models.ShieldStatus]:
        return next((each for each in self.shields() if each.id == shield_id), None)

    def ssh_access(self) -> models.SshAccessStatus:
        return network.ssh()

    def freeze(self) -> models.FreezeStatus:
        return network.freeze()

    def job(self, job_id: str) -> Optional[models.Job]:
        return self.jobs.get(job_id)


__all__ = ["API", "Engine", "Page"]
