"""The agents screen's instances and coverage, read from ``agent_hooks`` and mapped to the public records (engine SDK A3,
design §17; DEC-298). Pattern: **Adapter** (the tracker's rows in, ``models.AgentInstance`` / ``AgentCoverage`` out).

An agent reads only its OWN instance and the sub-agents it started (security review U1): *instance* is the one the
connection resolved to (``agent_hooks.instance_of``); "" for an agent means none could be told, and it reads nothing
(LES-159). The owner (*agent* None) reads every one; the owner's own fields (the pid, working folder and config home)
come only with *owner* True, which the caller sets for the owner alone (review BB2: a viewer has no agent either).

Usage::

    live(agent=None, instance="", cursor="", wait=0, owner=False)   # (items, cursor): running now, or ended in the last minute;
                                                       # with *wait*, up to that many seconds for the next change
    ended(limit=20, cursor=None, agent=None, instance="", filters=HistoryFilters(), owner=False)   # (items, next cursor), newest first
    history_facets(kind="session")                    # AgentHistoryFacets: the agents and projects history offers
    profile(agent, home, project="")                  # AgentProfileDetail | None: what one profile runs under
    one(instance_id, agent=None, instance="", owner=False)   # AgentInstance or None
    actions(instance_id, agent=None, instance="", limit=50, cursor=None)   # (tuple[AgentAction, ...], next cursor) | None
    coverage(); profiles(); process(pid)               # AgentCoverage / AgentProfile tuples, an AgentProcess
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional

from ..kernel.agent_hosts import product_name
from ..kernel.query_values import page_offset
from . import models

#: The most instances one history page holds (the tracker's own bound), and actions one timeline page.
MAX_HISTORY_PAGE, MAX_ACTIONS_PAGE = 200, 200
#: The longest a live read waits for the next change (the dashboard's own long-poll bound).
MAX_WAIT_SECONDS = 25.0
#: The kinds of instance a history page holds (and its facets are read for).
KINDS = ("session", "sub-agent")
#: The history kind that pages the sessions, each followed by its sub-agents (the old history's nested rows).
ALL = "all"


@dataclass(frozen=True)
class HistoryFilters:
    """Which ended instances a history page holds ("" / 0 = any): one *agent*, one *project* folder name, ended *since*
    / *until* (unix seconds), an *outcome* (``refused``, ``too-late`` or ``stopped``), and their *kind* (sessions, or
    sub-agents: :data:`KINDS`; or :data:`ALL`: the sessions, each followed by its sub-agents)."""

    agent: str = ""
    project: str = ""
    since: float = 0.0
    until: float = 0.0
    outcome: str = ""
    kind: str = "session"


class BadFilter(ValueError):
    """A history filter names an agent Blackbox does not know, or an outcome or kind there is none of."""


def to_instance(row: Mapping[str, Any], *, owner: bool = False) -> models.AgentInstance:
    """One tracker row (``agent_hooks.instances.views``) as the public record: never a prompt's text or a sandbox
    profile; its working folder, config home and agent process id only for the *owner* (the person's own screen shows
    them, §17)."""
    action = row.get("last_action") or {}
    last_action = " ".join(part for part in (str(action.get("tool") or ""), str(action.get("what") or "")) if part)
    return models.AgentInstance(
        id=str(row["key"]), agent=str(row.get("agent") or ""), kind=str(row.get("kind") or "session"),
        status=str(row.get("status") or ("ended" if row.get("ended") is not None else "live")),
        started=float(row.get("started") or 0), last=float(row.get("last") or 0),
        ended=float(row["ended"]) if row.get("ended") is not None else None, end_reason=str(row.get("end_reason") or ""),
        parent=str(row.get("parent") or ""), sub_agents=tuple(str(sub["key"]) for sub in row.get("sub_agents") or ()),
        project=str(row.get("folder") or ""), task=str(row.get("task") or ""), model=str(row.get("model") or ""),
        launch=str(row.get("launch") or ""), protection=str(row.get("protection") or "hooks"),
        protection_label=str(row.get("protection_label") or ""), waiting_for=str(row.get("waiting_for") or ""),
        checked=int(row.get("checked") or 0), refused=int(row.get("refused") or 0), flagged=int(row.get("flagged") or 0),
        too_late=int(row.get("too_late") or 0), last_action=last_action[:200], root_note=str(row.get("root_note") or ""),
        type=str(row.get("type") or "")[:120], prompts=int(row.get("prompts") or 0),
        latest_action=_action(str(row["key"]), action) if action else None,
        cwd=str(row.get("cwd") or "")[:4096] if owner else "", profile=str(row.get("profile") or "")[:4096] if owner else "",
        agent_name=product_name(str(row.get("agent") or "")), pid=_pid(row.get("pid")) if owner else 0,
        root=row.get("root") is True, events=int(row.get("events") or 0), waiting=_waiting(row.get("waiting")))


def _pid(value: Any) -> int:
    """A tracker row's agent process id: a positive whole number, else 0 (none found)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _waiting(value: Any) -> str:
    """What a row waits for, when it is one the record names (the tracker's ``WAITING``), else ""."""
    return value if isinstance(value, str) and value in models.choices(models.AgentInstance, "waiting") else ""


def _action(instance_id: str, row: Mapping[str, Any]) -> models.AgentAction:
    """One timeline entry of *instance_id* (a tracker row, its text never read) as the public record."""
    from .. import agent_hooks
    return models.AgentAction(at=float(row.get("ts") or 0), kind=str(row.get("kind") or ""), tool=str(row.get("tool") or ""),
                              what=str(row.get("what") or "")[:300], verdict=str(row.get("verdict") or ""),
                              reason=str(row.get("reason") or "")[:300], late=row.get("late") is True,
                              entry_id=agent_hooks.entry_id(instance_id, row))


def _flattened(rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Each session row and, after it, every sub-agent row under it (the tracker nests them)."""
    out: list[Mapping[str, Any]] = []
    for row in rows:
        out.append(row)
        out.extend(_flattened(row.get("sub_agents") or ()))
    return out


def _visible(row: Mapping[str, Any], agent: Optional[str], instance: str) -> bool:
    """The owner sees every row; an agent only its own instance and the sub-agents it started."""
    if agent is None:
        return True
    return bool(instance) and row.get("agent") == agent and instance in (row.get("key"), row.get("parent"))


def live(agent: Optional[str] = None, instance: str = "", cursor: str = "",
         wait: float = 0.0, owner: bool = False) -> tuple[tuple[models.AgentInstance, ...], str]:
    """The instances running now (or ended in the last minute), sessions first in start order, each followed by its
    sub-agents, and the cursor of this view. With *wait* and the *cursor* a previous view answered, it first waits up
    to that many seconds (at most :data:`MAX_WAIT_SECONDS`) for the next change (the dashboard's live long-poll)."""
    from .. import agent_hooks
    # WHY finite: a NaN wait is truthy and never reaches the tracker's deadline (a thread spun); inf waits not at all
    seconds = min(max(float(wait), 0.0), MAX_WAIT_SECONDS) if math.isfinite(float(wait)) else 0.0
    view = page_offset(cursor)
    if cursor and seconds:
        agent_hooks.tracking.wait(view, seconds)
    tree = agent_hooks.tracking.live()
    sessions = [row for product in tree.get("products") or () for profile in product.get("profiles") or ()
                for row in profile.get("instances") or ()]
    return (tuple(to_instance(row, owner=owner) for row in _flattened(sessions) if _visible(row, agent, instance)),
            str(tree.get("cursor") or ""))


def ended(limit: int = 20, cursor: Optional[str] = None, agent: Optional[str] = None, instance: str = "",
          filters: HistoryFilters = HistoryFilters(), owner: bool = False) -> tuple[tuple[models.AgentInstance, ...], Optional[str]]:
    """The ended sessions, newest first, a page at a time (*cursor*: the previous page's next cursor, the ``ended``
    time its last row had). An agent's history is its own instance, when it has ended. Kind :data:`ALL` pages the
    sessions the same way (the filters and *limit* bound the sessions) and follows each with its sub-agents, oldest
    first, as the old history nests them; the store's own bound (``MAX_INSTANCES``) bounds a page."""
    from .. import agent_hooks
    try:
        before = float(cursor) if cursor else 0.0
    except ValueError:
        before = 0.0
    if ((filters.agent and not agent_hooks.tracking.known(filters.agent)) or filters.outcome not in agent_hooks.tracking.HISTORY_OUTCOMES
            or filters.kind not in (*KINDS, ALL)):
        raise BadFilter("unknown agent, outcome or kind")
    kind = "session" if filters.kind == ALL else filters.kind
    page = agent_hooks.tracking.history(limit=max(1, min(int(limit), MAX_HISTORY_PAGE)), before=before, kind=kind,
                                        agent=filters.agent, project=filters.project[:200], since=filters.since,
                                        until=filters.until, outcome=filters.outcome)
    found = page.get("instances") or ()
    rows = [row for row in (_flattened(found) if filters.kind == ALL else found) if _visible(row, agent, instance)]
    following = page.get("next_before")
    return tuple(to_instance(row, owner=owner) for row in rows), (str(following) if following and agent is None else None)


def history_facets(kind: str = "session") -> models.AgentHistoryFacets:
    """The agents and project folder names among every ended instance of *kind* (the owner's history view);
    :class:`BadFilter` for a kind there is none of."""
    from .. import agent_hooks
    if kind not in KINDS:
        raise BadFilter("unknown kind")
    facets = agent_hooks.tracking.history(limit=1, kind=kind).get("facets") or {}
    return models.AgentHistoryFacets(
        agents=tuple(models.AgentFacet(id=str(each.get("id") or ""), name=str(each.get("name") or ""))
                     for each in facets.get("agents") or ()),
        projects=tuple(str(project) for project in facets.get("projects") or ()))


def one(instance_id: str, agent: Optional[str] = None, instance: str = "", owner: bool = False) -> Optional[models.AgentInstance]:
    """One instance by its id; None when there is none, or it is not the asking agent's."""
    from .. import agent_hooks
    found = agent_hooks.tracking.detail(instance_id)
    row = (found or {}).get("instance")
    return to_instance(row, owner=owner) if row and _visible(row, agent, instance) else None


def actions(instance_id: str, agent: Optional[str] = None, instance: str = "", limit: int = 50,
            cursor: Optional[str] = None) -> Optional[tuple[tuple[models.AgentAction, ...], Optional[str]]]:
    """An instance's timeline, oldest first, a page at a time (*cursor*: the offset a previous page answered); None when
    there is no such instance or it is not the asking agent's. Never a prompt's text: the tracker is asked without it."""
    from .. import agent_hooks
    offset = page_offset(cursor)
    size = max(1, min(int(limit), MAX_ACTIONS_PAGE))
    found = agent_hooks.tracking.detail(instance_id, offset=offset, limit=size + 1)
    if not found or not _visible(found.get("instance") or {}, agent, instance):
        return None
    rows = list(found.get("actions") or ())
    items = tuple(_action(instance_id, row) for row in rows[:size])
    return items, (str(offset + size) if len(rows) > size else None)


def exported(instance_id: str) -> Optional[models.ExportedInstance]:
    """One instance and its timeline as the history export holds it (``agent_hooks.tracking.EXPORT_ACTIONS`` entries
    at most, oldest first), the owner's view; never a prompt's text. None when the instance is gone."""
    from .. import agent_hooks
    found = agent_hooks.tracking.detail(instance_id, offset=0, limit=agent_hooks.tracking.EXPORT_ACTIONS)
    if not found or not found.get("instance"):
        return None
    return models.ExportedInstance(instance=to_instance(found["instance"], owner=True),
                                   actions=tuple(_action(instance_id, row) for row in found.get("actions") or ()))


def profiles() -> tuple[models.AgentProfile, ...]:
    """Every config home of every agent (``agent_hooks.tracking.profile_rows``)."""
    from .. import agent_hooks
    return tuple(models.AgentProfile(agent=row.agent, home=row.home, config=row.config, default=row.default,
                                     hooked=row.hooked,
                                     problems=tuple(models.AgentProblem(kind=problem.kind, file=problem.file,
                                                                        detail=problem.detail, fixable=problem.fixable)
                                                    for problem in row.problems))
                 for row in agent_hooks.tracking.profile_rows())


def process(pid: int) -> models.AgentProcess:
    """Process *pid*: whose agent session it belongs to (``agent_hooks.owners``) and its program, code signer and
    sandbox (``agent_hooks.process_facts``: codesign runs here)."""
    from .. import agent_hooks
    owner = agent_hooks.owners.of_pid(pid)
    facts = agent_hooks.process_facts.facts(pid)
    return models.AgentProcess(
        pid=pid, found=facts.found or owner is not None, exists=facts.found, owned=owner is not None,
        agent=owner.agent if owner else "",
        instance=owner.instance if owner else "", sub_agent=owner.sub_agent if owner else "",
        agent_pid=owner.pid if owner else 0, folder=owner.folder if owner else "", path=facts.path,
        signer_kind=facts.signer.kind, signer=facts.signer.signer, team=facts.signer.team, verified=facts.signer.verified,
        notarised=facts.signer.notarised, sandboxed=facts.sandboxed, app_sandbox=facts.app_sandbox)


def coverage() -> tuple[models.AgentCoverage, ...]:
    """Each coding agent kind Blackbox knows on this machine, with its processes running now with no session, its hook
    config, recent sessions and trust step, and whether File Shield's sandbox still starts it — what the dashboard's
    ``GET /api/agent-hooks`` answers per agent."""
    from .. import agent_hooks, shields
    unprotected: dict[str, int] = {}
    for run in agent_hooks.tracking.live().get("unprotected") or ():
        unprotected[str(run.get("agent") or "")] = unprotected.get(str(run.get("agent") or ""), 0) + 1
    sandboxed = shields.sandboxed_agents()
    return tuple(models.AgentCoverage(agent=row.id, name=row.name, state=row.state, detail=row.detail,
                                      last_event=row.last_event, events=int(row.events),
                                      unprotected_runs=unprotected.get(row.id, 0), config=str(row.config or ""),
                                      sessions=tuple(_hook_session(each) for each in row.sessions),
                                      trust_note=str(row.trust_note or ""), sandboxed=row.id in sandboxed)
                 for row in agent_hooks.rows())


def _hook_session(row: Mapping[str, Any]) -> models.AgentHookSession:
    """One of an agent's recent sessions as its hooks recorded it (hashed id only)."""
    return models.AgentHookSession(
        id=str(row.get("id") or ""), first=float(row.get("first") or 0), last=float(row.get("last") or 0),
        events=int(row.get("events") or 0), tools=int(row.get("tools") or 0), blocked=int(row.get("blocked") or 0),
        too_late=int(row.get("too_late") or 0), folder=str(row.get("folder") or ""), ended=row.get("ended") is True,
        sandboxed=row.get("sandboxed") is True)


def unprotected() -> tuple[models.AgentUnprotectedRun, ...]:
    """Each agent process running now with no Blackbox session (``agent_hooks.tracking.live``'s ``unprotected``):
    what the live view lists under its product. The owner's."""
    from .. import agent_hooks
    return tuple(models.AgentUnprotectedRun(
        pid=int(run.get("pid") or 0), agent=str(run.get("agent") or ""), name=str(run.get("name") or ""),
        launch=str(run.get("launch") or ""), profile=str(run.get("profile") or "")[:4096], started=float(run.get("started") or 0),
        folder=str(run.get("folder") or "")[:4096], reason=str(run.get("reason") or "")[:300])
        for run in agent_hooks.tracking.live().get("unprotected") or ())



def sandboxed_runs() -> list:
    """The live sandboxed agents and the profile each started in, as the shields' own record — built as the dashboard's
    shields routes build it (the shields may not import the agent tracker)."""
    from .. import agent_hooks, shields   # lazy: reading the contract must not load the tracker
    return [shields.RunningAgent(run.agent, run.instance, run.pid, run.profile) for run in agent_hooks.owners.sandboxed_runs()]


def finding_owners() -> Callable[[Any], Any]:
    """The agent tracker's resolver for a refusal's row, as the shields' own record (KI-588) — built once per listing.
    WHY the engine's own copy (beside the dashboard's shields routes): the shields may not import the agent tracker, so each caller
    that lists refusals hands the resolver in."""
    from .. import agent_hooks, shields   # lazy: reading the contract must not load the tracker
    owner_of = agent_hooks.owners.finding_owners()

    def resolve(row: Any) -> Any:
        found = owner_of(row)
        return shields.InstanceRef(found.agent, found.instance, found.sub_agent) if found is not None else None
    return resolve


__all__ = ["ALL", "MAX_ACTIONS_PAGE", "MAX_HISTORY_PAGE", "MAX_WAIT_SECONDS", "BadFilter", "HistoryFilters",
           "actions", "coverage", "ended", "exported", "finding_owners", "live", "one", "process", "profiles",]


def profile(agent: str, home: str, project: str = "") -> Optional[models.AgentProfileDetail]:
    """What one profile runs under, from the real files (``agent_hooks.tracking.profile``); None for an agent or a home
    Blackbox does not know (it never reads a path a caller chooses). The owner's."""
    from .. import agent_hooks
    found = agent_hooks.tracking.profile(agent[:60], home[:1000], project[:1000])
    if found is None:
        return None
    signer = found.get("signer") or {}
    return models.AgentProfileDetail(
        agent=str(found.get("agent") or ""), name=str(found.get("name") or ""), home=str(found.get("home") or ""),
        project=str(found.get("project") or ""), program=str(found.get("program") or ""),
        version=str(found.get("version") or ""), signature=str(found.get("signature") or ""),
        signer_kind=str(signer.get("kind") or ""), signer=str(signer.get("signer") or ""), team=str(signer.get("team") or ""),
        verified=signer.get("verified") if isinstance(signer.get("verified"), bool) else None,
        notarised=signer.get("notarised") is True, signature_pending=found.get("signature_pending") is True,
        sessions_path=str(found.get("sessions_path") or ""), sessions_exist=found.get("sessions_exist") is True,
        running_flags=_texts(found.get("running_flags")),
        instructions=tuple(models.AgentInstructionFile(
            path=str(row.get("path") or ""), scope=str(row.get("scope") or ""), size=int(row.get("size") or 0),
            modified=float(row.get("modified") or 0), text=str(row.get("text") or ""), truncated=row.get("truncated") is True)
            for row in found.get("instructions") or ()),
        settings=tuple(models.AgentScopeSettings(
            path=str(row.get("path") or ""), scope=str(row.get("scope") or ""),
            permission_mode=str(row.get("permission_mode") or ""), allowed=_texts(row.get("allowed")),
            denied=_texts(row.get("denied")), env_names=_texts(row.get("env_names")), model=str(row.get("model") or ""),
            blackbox_hooks=int(row.get("blackbox_hooks") or 0), other_hooks=int(row.get("other_hooks") or 0),
            hooks_off=row.get("hooks_off") is True, skips_prompts=_texts(row.get("skips_prompts")),
            unloadable=_texts(row.get("unloadable"))) for row in found.get("settings") or ()),
        mcp_servers=tuple(models.AgentMcpServer(name=str(row.get("name") or ""), source=str(row.get("source") or ""),
                                                launch=str(row.get("launch") or "")) for row in found.get("mcp_servers") or ()),
        definitions=_texts(found.get("definitions")), risks=_texts(found.get("risks")))


def _texts(values: Any) -> tuple[str, ...]:
    return tuple(str(value) for value in values or ())
