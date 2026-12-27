"""How a notification is worded: WHICH agent, WHAT it did in plain words, and Blackbox's VERDICT.

Every sentence built here is lock-screen safe — an agent's product name, the project folder's
NAME and a fixed description of what happened; never a path, a command, a prompt or an address.
One exception, on purpose: a listed package that already LANDED names its removal command, built
by Blackbox from the package manager and the package's name (the finding's ``advice``, KI-603) —
the person needs it at once.
``detail`` carries the finding's own title and evidence (both already redacted where they were
recorded), for a person who chose ``notifications.details``.

Usage::

    wording.finding(row)                 # Notice for one audit finding row, or None
    wording.lifecycle("started", instance_row, sub=None)
"""

from __future__ import annotations

import os
import time
from typing import Any, Mapping, Optional

from ..audit import SANDBOX_RECORDER, UNIDENTIFIED_RECORDER, protection_log
from ..kernel import constants, persistence_places, threat_ids
from ..kernel.agent_hosts import BY_ID, DECISION_TOO_LATE, NOT_VERIFIED, NOT_VERIFIED_SAID
from .model import Notice

ELEVATION_ID = "agent:elevation-request"
ROOT_ID = "agent:running-as-root"
#: An agent run with no Blackbox session (``agent_hooks.unguarded.UNGUARDED_ID``; notify does not import agent_hooks).
UNGUARDED_ID = "agent:unguarded-run"
#: The owner key used by a program Blackbox could not place (``dashboard.v1_routes.scope.record_unplaced``): refused.
OWNER_KEY_UNPLACED_ID = "blackbox-owner-key-from-unplaced-process"
#: What a finding of each category is, in the person's words.
WHAT = {
    "injection": "met a prompt-injection attempt", "escalation": "tried a dangerous command",
    "dependency": "tried to install a package on the threat list", "fileaccess": "reached for a sensitive file",
    "skill": "tried to use a suspicious skill", "secret": "was about to expose a secret",
    "ioc": "reached for an address on the threat list",
}
#: What an attempt on Blackbox itself was, by the finding's title (detection.paths.guard_secrets
#: names reading its keys; every other self-protection finding is a change).
SELF_PROTECTION_WHAT = {"Would read Blackbox's key files": "tried to read Blackbox's own keys",
                        "": "tried to change, remove or switch off Blackbox"}
#: Why, in a few words, by where the rule came from.
WHY = {"public": "it matches the verified threat graph", "community": "the community flagged it",
       "heuristic": "it looks like a known attack pattern", "custom": "one of your own rules covers it",
       "secret": "Blackbox's built-in protection covers it"}
_LEVEL = {"critical": "critical", "high": "warning", "medium": "warning"}


#: The finding of an agent not proven to run inside Blackbox's sandbox (``shields.files.sandbox.session_check.FINDING``,
#: its kind; notify reads the finding, not the shield's module).
OUTSIDE_SANDBOX = "agent-outside-sandbox"
#: The findings of Blackbox's own entry in an agent's settings: gone, or not to be read (``attach.entry_watch``).
AGENT_ENTRY_IDS = ("self-protection:agent-entry-removed", "self-protection:agent-settings-unreadable")
#: The findings about Blackbox's own hooks (``agent_hooks.launcher.unchecked``, ``agent_hooks.protect.hook_watch``), each
#: with what it means. No agent is known to have done it, so the title is the finding's own fixed one (BB-188, BB-307).
OWN_HOOK_IDS = {
    "self-protection:agent-hook-no-python": "While Blackbox's hook finds no Python, what your AI agents do is not checked, in "
                                            "Block mode too. Open Blackbox to see whether checking has resumed.",
    "self-protection:agent-hook-changed": "Without its hook Blackbox does not see what the agent does. Open Blackbox to see "
                                          "which agent, and whether the hook is back.",
    "self-protection:hook-interpreter-changed": "What the hooks report is not believed until you protect the agent again on "
                                                "Blackbox's dashboard. Do that only if you know why the program changed."}
#: The finding that Blackbox's threat graph is not answering (``dashboard.sync_meter.lookup_alarm``, its kind).
GRAPH_UNAVAILABLE = "threat-graph-unavailable"
#: Whose rule protected a path (``detection``'s protected-path finding, ``fields["protected_by"]``): Blackbox's default.
PROTECTED_BY_DEFAULT = "default"


#: A sandbox refusal of one access outside the person's own items (``shields.files.protect.sandbox_refusal_hit``):
#: ``files:sandbox-<what was refused>``. A refusal only with its fields (:func:`_is_refused_access`): the same prefix
#: starts :data:`LOST_COVER`'s.
SANDBOX_ACCESS = "files:sandbox-"
#: What such a refusal was of, by the sandbox's own label; any other label is said as the plain access it is.
SANDBOX_ACCESS_WORDS = {"protected": "something Blackbox keeps closed to agents", "keychain": "the keychain", "internet": "the internet",
                        "docker": "Docker", "clipboard": "the clipboard", "screen": "the screen", "camera-mic": "the camera or microphone",
                        "local-ports": "a service on this computer"}
#: The findings of a place the Linux sandbox should close and could not, or closed again late
#: (``shields.files.sandbox.platform.linux.cover_events``, its six ids), each with its notice's title. Nothing was refused
#: there: an agent may HAVE the place open. The body is the finding's own title, a fixed sentence that names no path.
LOST_COVER = {"files:sandbox-place-left-open": "A place is open to an agent", "files:sandbox-cover-opened": "A protected place is open to an agent",
              "files:sandbox-cover-stopped": "Blackbox stopped an agent", "files:sandbox-place-not-closed": "Blackbox did not start an agent",
              "files:sandbox-cover-changed": "A protected place was open for a moment",
              "files:sandbox-cover-not-told": "A protected place was open for a moment"}
#: A prompt that names an item the person protects (``shields.files.protect.MENTION_ID``).
MENTION_ID = "files:protected-mention"


def _kind(row: Mapping[str, Any]) -> str:
    """The finding's own kind: its ``matched``, else the last part of its identifier (``blackbox:package-unchecked``).
    WHY both: the audit keeps no ``matched`` (BB-160 seen again on the final round: every stored row fell through to
    its category's words), while a finding not yet stored has it."""
    return str(row.get("matched") or "") or str(row.get("identifier") or "").rsplit(":", 1)[-1]


def _reason(row: Mapping[str, Any], what: str, why: str) -> tuple[str, str]:
    """(what it did, why) from the finding's OWN kind (:func:`_kind`), where its category and source alone would name a
    neighbouring reason (BB-160): an install Blackbox could not check, an agent not proven inside the sandbox, the
    threat graph not answering, a default path (``fields`` the audit keeps for the person's own rules)."""
    kind, fields = _kind(row), row.get("fields") or {}
    if kind == constants.UNCHECKED_PACKAGE:
        return "tried to install a package Blackbox could not check against the threat graph", "Blackbox could not check it"
    if kind == threat_ids.package_rules.VERSION_UNKNOWN:
        return ("tried to install a package with known-bad versions without naming a version",
                "Blackbox can not tell which version would be installed")
    if kind == OUTSIDE_SANDBOX:
        return ("acted without being proven to run inside Blackbox's sandbox",
                "an agent here runs inside the sandbox, and this one could not be shown to")
    if kind == GRAPH_UNAVAILABLE:
        return ("could not have its packages and addresses checked: Blackbox's threat graph is not answering",
                "Blackbox watches that its threat graph answers")
    if isinstance(fields, Mapping) and fields.get("protected_by") == PROTECTED_BY_DEFAULT:
        return what, "it is a file Blackbox protects by default"
    return what, why


#: Who a sandbox refusal no agent instance could be found for is said to be (never "agent-sandbox").
SANDBOX_PROGRAM = "a program in Blackbox's agent sandbox"
#: How a finding of no agent's (``audit.UNIDENTIFIED_RECORDER``) names what it is about.
UNIDENTIFIED_PROGRAM = "a program Blackbox could not identify"


def agent_name(agent: str) -> str:
    """The product's name for an agent id (the Hermes agent for Blackbox's own host)."""
    if agent in BY_ID:
        return BY_ID[agent].name
    if agent == SANDBOX_RECORDER:
        return SANDBOX_PROGRAM
    if agent == UNIDENTIFIED_RECORDER:
        return UNIDENTIFIED_PROGRAM
    return "Your Hermes agent" if agent in ("", "hermes") else agent


def project_of(path: Any) -> str:
    return os.path.basename(str(path or "").rstrip("/"))[:80]


def _where(project: str) -> str:
    return f" in {project}" if project else ""


#: The longest detail an ask's notice carries (what the person may choose to show beside it).
ASK_DETAIL_CHARS = 400


def ask(waiting: Any, now: float = 0.0) -> Notice:
    """An agent's waiting ask (``shields.front.OpenAsk``) as a notice: which agent wants which permission, and where to
    answer. Lock-screen safe: the project by its folder's name only. The detail (shown only when the person chose
    details) is Blackbox's own words too: the folder, the permission and what allowing it costs, at most
    :data:`ASK_DETAIL_CHARS`. WHY never the shield's sentence (review of d11714b814): it ends with the agent's own
    claim, and no notification carries an agent's words."""
    name = waiting.agent_name or agent_name(waiting.agent)
    permission = waiting.name or waiting.permission
    project = project_of(waiting.project)
    detail = f"{name}{_where(waiting.project)} wants to use {permission}." + (f" {waiting.cost}" if waiting.cost else "")
    return Notice(id=f"ask:{waiting.id}", ts=waiting.created or now, category="security", kind="ask", level="warning",
                  title=f"{name} asks for your answer",
                  body=f"{name}{_where(project)} wants to use {permission}. Answer it on Blackbox's dashboard.",
                  detail=detail[:ASK_DETAIL_CHARS], agent=waiting.agent, agent_name=name, instance=waiting.instance,
                  project=project)


#: The kinds of :func:`switched`'s notices.
SWITCH_KINDS = ("protection-stopped", "protection-started")
#: The kinds of :func:`graph_paused` and :func:`graph_resumed`.
PAUSE_KINDS = ("graph-checks-paused", "graph-checks-resumed")
#: What a dashboard that starts tells though it began before none ran: switches, graph pauses, and a freeze still in force (``shield:freeze-started``, keyed on the freeze id, told once, outlasting an upgrade — BB-411).
TOLD_AT_START = SWITCH_KINDS + PAUSE_KINDS + ("shield:freeze-started",)
#: The findings Blackbox makes about itself as it starts, before the notifier's first look (BB-398): told when recent.
FOUND_AT_START = ("agent-entry", "own-hook")
#: Where a start came from (``audit.protection_log.start_protection``), in the person's words.
_STARTED_FROM = {"dashboard": "from the dashboard", "engine": "through Blackbox's engine", "terminal": "from a terminal"}


def switched(entry: Mapping[str, Any], stopped_at: float = 0.0) -> Notice:
    """Protection switched off or on (one of ``audit.protection_log.switches``): when, and by whom or from where;
    *stopped_at*: when the Stop a start ends was made (0: not known). A stop is critical: quiet hours show it too."""
    at = float(entry["at"])
    common = {"id": f"protection:{entry.get('seq')}:{at:.3f}", "ts": at, "category": "security"}
    if entry.get("what") == protection_log.STOPPED:
        return Notice(kind=SWITCH_KINDS[0], level="critical", title="Blackbox's protection was stopped",
                      body=f"Stopped at {_clock(at)}, after a person confirmed it. Agents are not checked or sandboxed until "
                           "you start it again. If that was not you, start it now.", **common)
    came = _STARTED_FROM.get(str(entry.get("agent") or ""), "")
    off = f" It had been off since {_clock(stopped_at)}." if stopped_at else ""
    return Notice(kind=SWITCH_KINDS[1], level="info", title="Blackbox's protection is on again",
                  body=f"Started at {_clock(at)}{' ' + came if came else ''}.{off} Agents started while it was stopped run "
                       "outside the sandbox until you restart them.", **common)


def graph_paused(since: float, why: str) -> Notice:
    """The threat graph's node was stopped at *since* to protect the disk (*why*: ``kernel.node_pause.reason``)."""
    return Notice(id=f"graph-paused:{since:.3f}", ts=since, category="security", kind=PAUSE_KINDS[0], level="warning",
                  title="Checks against the threat graph are paused",
                  body=f"The disk is nearly full ({why}), so Blackbox stopped the threat graph at {_clock(since)}. Packages and "
                       "addresses your agents use are not checked against it. Free up space: it starts again by itself.")


def graph_resumed(since: float, now: float) -> Notice:
    """The pause that began at *since* is over: the disk has room."""
    return Notice(id=f"graph-resumed:{since:.3f}", ts=now, category="security", kind=PAUSE_KINDS[1], level="info",
                  title="The threat graph is starting again",
                  body=f"The disk has room again. Checks against the threat graph were paused from {_clock(since)} to {_clock(now)}; "
                       "they are back once the graph answers, usually within a few minutes.")


def _clock(at: float) -> str:
    return time.strftime("%H:%M", time.localtime(at))


def _about_the_agent(identifier: str, key: str, name: str, subject: str, project: str, row: Mapping[str, Any],
                     common: dict[str, Any]) -> Notice:
    """The notice of a finding about the agent itself: a program it runs as root, a run Blackbox
    does not see, a request for root, Blackbox's own entry gone from its settings, the owner key from a program no one
    could place."""
    if identifier in AGENT_ENTRY_IDS:   # not something the agent is known to have done: Blackbox's own words, no "tried to"
        return Notice(id=key, kind=FOUND_AT_START[0], level="critical", title=str(row.get("title") or "")[:200],
                      body=str(row.get("advice") or "")[:400], **common)
    if identifier in OWN_HOOK_IDS:
        return Notice(id=key, kind=FOUND_AT_START[1], level="warning", title=str(row.get("title") or "")[:200],
                      body=OWN_HOOK_IDS[identifier], **common)
    if identifier == ROOT_ID:
        return Notice(id=key, kind="running-as-root", level="critical", title=f"{name} is running a program as root",
                      body=f"A program {name} started{_where(project)} is running with administrator (root) rights. "
                           "Open Blackbox to see which.", **common)
    if identifier == UNGUARDED_ID:
        return Notice(id=key, kind="unguarded-run", level="critical", title=f"{name} is running without Blackbox{_where(project)}",
                      body=f"Blackbox sees none of what this {name} session does: "
                           f"{str(row.get('evidence') or 'it sent no hook event')[:300]}. Open Blackbox to see it.", **common)
    if identifier == OWNER_KEY_UNPLACED_ID:
        return Notice(id=key, kind="owner-key-unplaced", level="warning", title=f"Blackbox refused {name}",
                      body="A program used Blackbox's owner key, and Blackbox could not read which program started it, so it did "
                           "not accept the key. Open Blackbox to see what to do if the program is yours.", **common)
    # Never what became of it: this is said as the agent asks, while the sandbox may still hold the command (BB-365).
    return Notice(id=key, kind="elevation-request", level="warning", title=f"{name} asked for administrator rights",
                  body=f"{subject}{_where(project)} used a command that asks for root (sudo). Blackbox recorded it.", **common)


def _is_refused_access(identifier: str, row: Mapping[str, Any]) -> bool:
    """Whether the row is an access the sandbox REFUSED, by the fields both of its writers set (``sandbox_refusal_hit``,
    ``sandbox_held_hit``), never by its identifier alone: a lost cover's starts the same way, and "was refused" was said
    of a place an agent had open (review of BB-226)."""
    fields = row.get("fields") or {}
    return identifier.startswith(SANDBOX_ACCESS) and fields.get("route") == "sandbox" and bool(fields.get("refused"))


def _is_own_start(identifier: str, row: Mapping[str, Any]) -> bool:
    """Whether the refusal is of what an agent program looks for by itself at every start (``shields.files.sandbox.own_start``):
    on record only, for told each time they hid the real ones (BB-401)."""
    return _is_refused_access(identifier, row) and bool((row.get("fields") or {}).get("own_start"))


def _refused_access(identifier: str, key: str, row: Mapping[str, Any], common: dict[str, Any]) -> Notice:
    """What the sandbox refused a program the agent started: one access, or the count it held back. WHY its own words
    (BB-226): the kernel refused that access only, and "Blackbox stopped Claude Code" was said of work that finished."""
    label, fields = identifier[len(SANDBOX_ACCESS):], row.get("fields") or {}
    what = SANDBOX_ACCESS_WORDS.get(label, "something outside what the sandbox allows")
    held = str(fields.get("held_back") or "")
    unnamed = " The system did not say which file." if label == "protected" and not held and not fields.get("path") else ""
    name, known = common["agent_name"], common["agent"] != SANDBOX_RECORDER
    who = f"a program {name} started" if known else name
    went_on = f"{name} itself was not stopped." if known else "The program itself was not stopped."
    return Notice(id=key, kind="refused-access", level="warning",
                  title=("Accesses" if held else "One access") + f" by {name} " + ("were" if held else "was") + " refused",
                  body=f"Blackbox's sandbox refused {who}{_where(common['project'])} {held or 'one'} access{'es' if held else ''} to "
                       f"{what}.{unnamed} {went_on}", **common)


def _by_the_sandbox(identifier: str, key: str, row: Mapping[str, Any], common: dict[str, Any]) -> Optional[Notice]:
    """The notice of what the sandbox itself did or could not do: an access it refused, a place it could not keep closed;
    None for any other finding."""
    if _is_refused_access(identifier, row):
        return _refused_access(identifier, key, row, common)
    if identifier not in LOST_COVER:
        return None
    what = str(row.get("title") or LOST_COVER[identifier])[:200]
    return Notice(id=key, kind="lost-cover", level="warning", title=LOST_COVER[identifier],
                  body=f"{what}. Open Blackbox to see which place, and what to do.", **common)


def finding(row: Mapping[str, Any]) -> Optional[Notice]:
    """The notice for one audit finding row (``audit.read_findings``); None for a row with no identifier or an agent's own start."""
    identifier = str(row.get("identifier") or "")
    if not identifier or _is_own_start(identifier, row):
        return None
    agent = str(row.get("framework") or "hermes")
    # A Hermes row's workspace is its Hermes home: the folder the agent works in names the project (KI-603).
    name, project = agent_name(agent), project_of(row.get("folder") or row.get("workspace"))
    subject = name[:1].upper() + name[1:]   # a sentence that starts with the name
    ts = float(row.get("ts") or 0)
    stopped = str(row.get("decision") or "") in ("block", "blocked")
    severity = str(row.get("severity") or "")
    instance = str(row.get("session_id") or (row.get("fields") or {}).get("session") or "")
    detail = " — ".join(part for part in (str(row.get("title") or ""), str(row.get("evidence") or "")) if part)[:400]
    common = dict(ts=ts, category="security", agent=agent, agent_name=name, instance=instance, project=project, detail=detail)
    key = f"finding:{identifier}:{ts:.6f}:{row.get('tool_call_id') or ''}"
    if identifier in (ROOT_ID, UNGUARDED_ID, ELEVATION_ID, OWNER_KEY_UNPLACED_ID, *AGENT_ENTRY_IDS, *OWN_HOOK_IDS):
        return _about_the_agent(identifier, key, name, subject, project, row, common)
    if said := _by_the_sandbox(identifier, key, row, common):
        return said
    if identifier == MENTION_ID and not stopped:
        # The PROMPT, not an action (BB-227: it read "Flagged, not stopped" beside the refusal of the read itself).
        return Notice(id=key, kind="protected-mention", level="warning", title=f"A prompt to {name} names something you protect",
                      body=f"A prompt{_where(project)} names an item you protect. The prompt itself opened nothing. "
                           "File Shield refuses an agent that reaches for the item, and tells you when it does.", **common)
    what, why = _reason(row, WHAT.get(str(row.get("category") or ""), "did something Blackbox watches for"),
                        WHY.get(str(row.get("source") or ""), "a Blackbox rule covers it"))
    if persistence_places.is_startup_item(identifier):
        what, why = "tried to leave something that starts by itself later", "nothing an agent leaves may run outside its checks"
    if threat_ids.is_self_protection(identifier):
        # Blackbox protecting itself, said as that (KI-PENDING-c4249e: it read "reached for a sensitive file").
        what, why = SELF_PROTECTION_WHAT.get(str(row.get("title") or ""), SELF_PROTECTION_WHAT[""]), "Blackbox protects itself"
    if str(row.get("decision") or "") == DECISION_TOO_LATE:
        # Decided to stop, but the agent's hook had stopped waiting: the action RAN (KI-PENDING-f5765e).
        return Notice(id=key, kind="too-late", level="critical", title=f"Blackbox could not stop {name} in time",
                      body=f"{subject}{_where(project)} {what}. Blackbox decided to stop it, but its answer came after the agent's "
                           f"limit, so the action ran: {why}.", **common)
    if row.get("after_install") and str(row.get("category") or "") == "dependency":
        # It already ran: what to do now is the message (the removal, the install-scripts warning).
        return Notice(id=key, kind="installed", level="critical" if severity == "critical" else "warning",
                      title=f"{name} installed a package on the threat list",
                      body=f"{subject}{_where(project)} installed a package on the threat list ({why}). "
                           + (str(row.get("advice") or "")[:400] or "Remove it, and check what its install scripts changed."),
                      **common)
    mark, said = (" (not verified)", f" {NOT_VERIFIED_SAID}") if row.get(NOT_VERIFIED) else ("", "")
    if stopped:
        return Notice(id=key, kind="stopped", level="critical" if severity == "critical" else "warning", title=f"Blackbox stopped {name}{mark}",
                      body=f"{subject}{_where(project)} {what}. Stopped by Blackbox: {why}.{said}", **common)
    return Notice(id=key, kind="flagged", level=_LEVEL.get(severity, "info"), title=f"Blackbox flagged {name}{mark}",
                  body=f"{subject}{_where(project)} {what}. Flagged, not stopped: {why}.{said}", **common)


def _instance_common(row: Mapping[str, Any]) -> dict[str, Any]:
    agent = str(row.get("agent") or "")
    return dict(agent=agent, agent_name=agent_name(agent), instance=str(row.get("key") or ""), project=str(row.get("folder") or "")[:80])


def lifecycle(kind: str, row: Mapping[str, Any], parent: Optional[Mapping[str, Any]] = None, now: float = 0.0) -> Notice:
    """An agent's (or sub-agent's) start, end or wait as a notice. *row*: its live-tree row;
    *parent*: a sub-agent's session row."""
    session = parent or row
    common = _instance_common(session)
    name, where = common["agent_name"], _where(common["project"])
    sub = f"sub-agent {row.get('type')}" if parent is not None and row.get("type") else "a sub-agent" if parent is not None else ""
    key = f"lifecycle:{kind}:{row.get('key')}:{float(row.get('ended') or row.get('started') or now):.3f}"
    protection = "inside Blackbox's sandbox" if session.get("sandboxed") else "checked by Blackbox's hooks"
    if kind == "started":
        title = f"{name} started {sub}" if sub else f"{name} started"
        body = f"{name}{where} started {sub}." if sub else f"{name} started a session{where}, {protection}."
    elif kind == "ended":
        title = f"{name}: {sub} finished" if sub else f"{name} ended"
        body = f"{sub.capitalize()} of {name}{where} finished." if sub else f"{name}'s session{where} ended."
    else:   # waiting
        waiting_for = str(row.get("waiting_for") or "you")
        title, key = f"{name} is waiting for you", f"lifecycle:waiting:{row.get('key')}:{int(row.get('last') or now)}"
        body = f"{name}{where} is waiting for {waiting_for}."
    return Notice(id=key, ts=now, category="lifecycle", kind=kind if not sub else f"sub-agent-{kind}", level="info",
                  title=title, body=body, **common)


def digest(row: Mapping[str, Any], now: float, *, final: bool) -> Notice:
    """What a session did, in one line (*final*: it just ended)."""
    common = _instance_common(row)
    checked, refused, flagged = int(row.get("checked") or 0), int(row.get("refused") or 0), int(row.get("flagged") or 0)
    too_late = int(row.get("too_late") or 0)
    verdict = "none refused" if not refused else f"{refused} refused"
    if too_late:
        verdict += f", {too_late} not stopped in time"
    if flagged:
        verdict += f", {flagged} flagged"
    subs = len(row.get("sub_agents") or [])
    with_subs = f", {subs} sub-agent{'s' if subs != 1 else ''}" if subs else ""
    key = f"digest:{row.get('key')}:{'end' if final else int(now // 60)}"
    return Notice(id=key, ts=now, category="digest", kind="digest", level="warning" if refused or too_late else "info",
                  title=f"{common['agent_name']}{_where(common['project'])}", body=f"{checked} actions checked{with_subs}: {verdict}.",
                  **common)


def unprotected(row: Mapping[str, Any], now: float) -> Notice:
    agent = str(row.get("agent") or "")
    name = agent_name(agent)
    return Notice(id=f"unprotected:{agent}:{row.get('pid')}:{float(row.get('started') or 0):.0f}", ts=now, category="security",
                  kind="unprotected", level="warning", title=f"{name} is running without Blackbox",
                  body=f"A {name} process is running and Blackbox sees none of its actions. Open Blackbox to see why.",
                  detail=str(row.get("reason") or "")[:300], agent=agent, agent_name=name)


def hooks_off(problem: Mapping[str, Any], agent: str, now: float) -> Notice:
    name = agent_name(agent)
    return Notice(id=f"hooks-off:{agent}:{problem.get('kind')}:{problem.get('file')}", ts=now, category="security", kind="hooks-off",
                  level="warning", title=f"Blackbox's hooks are off for {name}",
                  body=f"A setting keeps Blackbox's hooks from running in {name}. Open Blackbox to see which.",
                  detail=str(problem.get("detail") or "")[:300], agent=agent, agent_name=name)


def summary(count: int, now: float) -> Notice:
    return Notice(id=f"summary:{int(now)}", ts=now, category="security", kind="summary", level="info", title="Blackbox",
                  body=f"{count} more notification{'s' if count != 1 else ''} — open Blackbox to see them.")
