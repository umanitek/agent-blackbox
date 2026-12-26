"""The records the dashboard's read-only view reads (DEC-332): one reduction per record kind, the ONE place each is
built, so no handler decides on its own what the view may see.

Usage (the v1 handlers, for a VIEWER caller only; the owner reads the record whole)::

    viewer.finding(finding)          # -> models.Finding with no place, session, command, rule or filled-in title
    viewer.instance(agent_instance)  # -> models.AgentInstance with no folder, config home, task or action text, opaque ids
    viewer.old_answer(answer)        # -> an old dashboard route's JSON with every place-like text emptied

The read-only view is a proxy that shows the dashboard to people who are not the person (a demo's guests): what it
reads names no folder, session, project, working folder, config home, command, path-like fact, rule id, evidence,
matched text, tool input, prompt text, or a title with an indicator filled in. Each reduction keeps the record's
shape (the page draws it as it draws the owner's) and empties what could hold any of those. A text that LOOKS like a
place (:func:`place_free`) is emptied whole, never trimmed: a quote is never cut out of finished text (privacy
review R5). A name the person chose (a custom agent's, a profile's, an MCP tool's, a list they added) reads as a
generic label or an :func:`opaque` id, and an agent's own word as nothing: only Blackbox's closed words and the
catalogues' names pass (:mod:`.names`, AU1).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import re

from .. import models
from ..verdicts import agent_view
from . import names
from .names import ADDED_LIST, AGENT_FACT, CUSTOM_AGENT, MCP_TOOL

#: A finding's title as the view reads it, by its category. WHY a table of our own words: a rule's recorded title
#: can carry the indicator it matched ("a listed domain: <the domain>"), and no category label table exists in the
#: kernel; these titles hold nothing the finding met. A category not named here reads :data:`FINDING_TITLE`.
CATEGORY_TITLES = {
    "ioc": "A listed threat indicator", "dependency": "A listed package", "injection": "A prompt injection",
    "escalation": "An attempt to gain more power", "fileaccess": "A protected file or place was reached",
    "skill": "A listed agent skill", "secret": "A secret in an action", "credentials": "A credential in an action",
    "self-protection": "An attempt to switch Blackbox off", "security": "A security setting was touched",
}
FINDING_TITLE = "Something Blackbox found"
#: A shield event's title as the view reads it, by its outcome (an event's own title names the path or host).
EVENT_TITLES = {"blocked": "Blackbox stopped an action", "flagged": "Blackbox flagged an action",
                "seen": "Blackbox saw activity"}
EVENT_TITLE = "A shield event"
#: The labels of a shield event's facts (``shields.contract.EventFact``, every shield's ``events.py``) whose value the
#: view reads empty even when it is not shown fixed-width. WHY a list of labels: a fact's ``mono`` says only how the
#: page draws it, and some that name the person are drawn plain — Network Shield's SSH "Account" (a login name),
#: File Shield's sandbox denial "Program" (the program, often its path), Trader Shield's "Session" (it ends in the
#: session id), "Reached for" (a wallet name read out of the finding's title, which a local rule's title can be) and
#: "Warning signs before it" (earlier findings' titles, emptied from the steps too). The fixed-width ones are named as
#: well, so a shield that later draws one plain still has it emptied: "Protected", "Path", "File" (a place), "Host",
#: "Domain", "Address" (where it went), "Key" (an SSH key's fingerprint), "Command" and "Rule" (the call and the
#: person's own rule). Every other fact (Blackbox's own words: "Agent", "Change", "List", "Tool", "Decision",
#: "Severity", a threat profile's closed words) passes through :func:`place_free`.
PERSONAL_FACT_LABELS = frozenset({
    "Account", "Program", "Session", "Reached for", "Warning signs before it",
    "Protected", "Path", "File", "Host", "Domain", "Address", "Key", "Command", "Rule",
})
#: What makes a text a place: a path separator, a home folder, or a dot-file or glob at its start.
_PLACE = re.compile(r"[/\\~]|^\s*[.*]")


def place_free(text: str) -> str:
    """*text*, or "" when it looks like a place (:data:`_PLACE`)."""
    return "" if _PLACE.search(text or "") else text


#: The tiers whose identifiers are a public graph's (they name the threat for anyone); any other tier's id can name
#: the person's own rule (a watch rule's id holds the host they watch) and reaches the view only as :func:`opaque`.
PUBLIC_TIERS = ("verified", "community")


def opaque(identifier: str) -> str:
    """*identifier* as the view reads a rule the person made: a stable token that names nothing ("local:" + 16 hex),
    keyed by this Blackbox's own secret (``kernel.session_token.opaque_secret``) so a guest can not test candidates."""
    from ...kernel import session_token
    keyed = hmac.new(session_token.opaque_secret(), identifier.encode("utf-8"), hashlib.sha256)
    return "local:" + keyed.hexdigest()[:16]


def _agent_id(agent_id: str) -> str:
    """A catalogue agent's id as given ("" too); any other (``custom:<name>``, a folder's hash) :func:`opaque`, so one
    custom agent reads one id across an answer."""
    return agent_id if not agent_id or names.is_catalogue_agent(agent_id) else opaque(agent_id)


def finding(found: models.Finding) -> models.Finding:
    """The agent's view (``verdicts.agent_view``: no rule id, no source, no prompt text) with nothing that names a place,
    a session, a command or what matched: the title is the category's (:data:`CATEGORY_TITLES`), and the advice and
    the de-duplication key are empty (a rule's advice can name what it met; the key holds the folder, the session and
    the person's words). A public graph's id stays (it names the threat; the one-finding read takes it); any other is
    :func:`opaque`. No occurrence, no host agent and no tool call id (it ties the finding to one call in the agent's own
    record); a custom agent's id :func:`opaque`, a tool only by its catalogue
    name (:func:`names.tool`)."""
    reduced = agent_view(found)
    shown_id = found.id if found.tier in PUBLIC_TIERS else opaque(found.id)
    # occurrence: the handle the owner-only conversation read takes; host_agent: a name the person chose (OpenClaw's)
    return dataclasses.replace(reduced, id=shown_id, title=CATEGORY_TITLES.get(found.category, FINDING_TITLE), advice="", project="",
                               matched="", evidence="", fields={}, key="", session="", folder="", occurrence="",
                               host_agent="", tool_call_id="", agent=_agent_id(found.agent), tool=names.tool(found.tool))


def _opaque_or_empty(identifier: str) -> str:
    return opaque(identifier) if identifier else ""


def instance(found: models.AgentInstance) -> models.AgentInstance:
    """As an agent reads it (no working folder, no config home) and no project, task, launch, root note or action text
    (each can name a folder or quote a command). Its id, parent and sub-agents are :func:`opaque`: each is an unkeyed
    hash of the session id or of the folder and the day (``kernel.agent_hosts.session_keys``), so a guest could hash
    guessed folders and match an instance to them; keyed alike, a sub-agent's parent still equals its session's id.
    No process id (the owner's only). Its end and wait only in the tracker's own words (an agent's own end word is its hook's), no type (a sub-agent's
    type or an --agent name can be one the person defined, and no catalogue of types exists), and a custom agent
    by an opaque id and a generic name."""
    return dataclasses.replace(found, id=opaque(found.id), parent=_opaque_or_empty(found.parent),
                               sub_agents=tuple(map(opaque, found.sub_agents)), cwd="", profile="", pid=0, project="", task="",
                               launch="", root_note="", last_action="", latest_action=None, type="",
                               end_reason=names.end_reason(found.end_reason), waiting_for=names.waiting_for(found.waiting_for),
                               agent=_agent_id(found.agent), agent_name=names.agent_name(found.agent_name))


def agent(found: models.Agent) -> models.Agent:
    """No folder; why it is not installed only when that names no place; a custom agent (or a folder-hashed id) by an
    opaque id and a generic name."""
    return dataclasses.replace(found, folder="", reason=place_free(found.reason), id=_agent_id(found.id),
                               name=names.agent_name(found.name))


def unprotected(run: models.AgentUnprotectedRun) -> models.AgentUnprotectedRun:
    """No folder, config home or launch command (a command with no "/" is still the person's: ``claude --resume
    <id>``); why it is unprotected only when that names no place."""
    return dataclasses.replace(run, folder="", profile="", launch="", reason=place_free(run.reason),
                               agent=_agent_id(run.agent), name=names.agent_name(run.name))


def coverage(row: models.AgentCoverage) -> models.AgentCoverage:
    """No hook config file (a path in the person's home) and no recent sessions (each keyed by an unkeyed hash of its
    session id, which a guest could match); the trust step and the detail only when they name no place."""
    return dataclasses.replace(row, detail=place_free(row.detail), agent=_agent_id(row.agent), name=names.agent_name(row.name),
                               config="", sessions=(), trust_note=place_free(row.trust_note))


def connected(card: models.ConnectedAgent) -> models.ConnectedAgent:
    """No folder; the label (the folder's name) only as a catalogue name (:func:`names.agent_label`)."""
    return dataclasses.replace(card, folder="", kind=_agent_id(card.kind), label=names.agent_label(card.kind, card.label))


def attach_coverage(bar: models.AgentAttachCoverage) -> models.AgentAttachCoverage:
    def one(row: models.AttachedAgent) -> models.AttachedAgent:
        return dataclasses.replace(row, target="", kind=_agent_id(row.kind), label=names.agent_label(row.kind, row.label))
    return dataclasses.replace(bar, unprotected=tuple(map(one, bar.unprotected)), recent=tuple(map(one, bar.recent)))


def shield(status: models.ShieldStatus) -> models.ShieldStatus:
    """No chosen options (File Shield's list the protected places, Trader Shield's the wallets); a card row's words and
    a problem only when they name no place (File Shield's card lists each protected item)."""
    def row(each: models.ShieldRow) -> models.ShieldRow:
        return dataclasses.replace(each, text=place_free(each.text), sub=place_free(each.sub))
    sections = tuple(dataclasses.replace(section, rows=tuple(map(row, section.rows))) for section in status.sections)
    return dataclasses.replace(status, options=(), problems=tuple(map(place_free, status.problems)), sections=sections)


def shield_event(event: models.ShieldEvent) -> models.ShieldEvent:
    """No command, request, story or advice (File and Network Shield write the path or host into each), a title by its
    outcome (:data:`EVENT_TITLES`), an :func:`opaque` identifier (Network Shield's is ``ioc:domain:<the domain>``,
    Trader Shield's can be the person's own rule), no session id, a fact's value empty when it is shown fixed-width
    (a path, a host) or names the person (:data:`PERSONAL_FACT_LABELS`) and otherwise only when it names no place,
    and each step's label, result and rule titles empty, its threats opaque ids. The "Agent" fact, the session's agent
    and every tool only by their catalogue names (a custom agent's, an MCP tool's are the person's). Never marked a
    Playground test (``sandbox``): those are the owner's alone."""
    facts = tuple(dataclasses.replace(fact, value=_fact_value(fact.label, fact.value, fact.mono))
                  for fact in event.facts)
    # a step's threats carry no tier: every one reaches the view as an opaque id (it may be the person's own rule)
    timeline = tuple(dataclasses.replace(step, label="", result="", threat_titles=(), threats=tuple(map(opaque, step.threats)),
                                         tool=names.tool(step.tool)) for step in event.timeline)
    # event_id hashes the event's time, command, session and facts: opaque, so a guest can not test guesses against it
    return dataclasses.replace(event, identifier=opaque(event.identifier), event_id=opaque(event.event_id),
                               title=EVENT_TITLES.get(event.outcome, EVENT_TITLE),
                               command="", asked="", story="", what_to_do=(), sandbox=False,
                               session=dataclasses.replace(event.session, id="", agent=_agent_id(event.session.agent)),
                               facts=facts, timeline=timeline, tool=names.tool(event.tool))


def _fact_value(label: str, value: str, mono: bool) -> str:
    """A fact's value as :func:`shield_event` reads it (its fields, not the record: one reduction per record kind)."""
    if mono or label in PERSONAL_FACT_LABELS:
        return ""
    return names.agent_fact(value) if label == AGENT_FACT else place_free(value)


def freeze(status: models.FreezeStatus) -> models.FreezeStatus:
    """No reason (the words whoever froze the machine wrote), no organisation (whose fleet this machine is in) and no
    detail (it can carry the helper's own error text)."""
    return dataclasses.replace(status, reason="", organisation="", detail="")


def public_list(row: models.PublicList) -> models.PublicList:
    """A list Network Shield ships by its id and name; a list added beside them (an add-on's, the person's) by an
    :func:`opaque` id and :data:`ADDED_LIST`. Its problem only when it names no place."""
    if names.built_in_list(row.id):
        return dataclasses.replace(row, problem=place_free(row.problem))
    return dataclasses.replace(row, id=opaque(row.id), name=ADDED_LIST, problem=place_free(row.problem))


def health(found: models.Health) -> models.Health:
    """No home folder (it names the person's account), no instance id and no proof (the SDK's check that it reached the
    recorded engine: the view checks nothing, and both would let a guest tell this engine from another)."""
    return dataclasses.replace(found, home="", instance_id="", proof=None)


#: A JSON value as an old (non-v1) dashboard route answers it.
JsonValue = None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]


def old_answer(answer: JsonValue) -> JsonValue:
    """An old dashboard route's JSON *answer* as the view reads it (security review AS1): its shape, keys, numbers and
    flags kept, every text that looks like a place emptied whole (:func:`place_free`: the graph status's node home and
    program, a health item naming a folder, an error quoting a path). Only for the reads the view lists whose answer
    holds no finding, command, setting or activity of the person's (``dashboard.v1_routes.VIEWER_OLD_READS``): this
    reduction empties places, it does not judge records."""
    if isinstance(answer, str):
        return place_free(answer)
    if isinstance(answer, list):
        return [old_answer(item) for item in answer]
    if isinstance(answer, dict):
        return {key: old_answer(item) for key, item in answer.items()}
    return answer


__all__ = [
    "ADDED_LIST",
    "AGENT_FACT",
    "CATEGORY_TITLES",
    "CUSTOM_AGENT",
    "EVENT_TITLE",
    "EVENT_TITLES",
    "FINDING_TITLE",
    "MCP_TOOL",
    "PERSONAL_FACT_LABELS",
    "PUBLIC_TIERS",
    "JsonValue",
    "agent",
    "attach_coverage",
    "connected",
    "coverage",
    "finding",
    "freeze",
    "health",
    "instance",
    "names",
    "old_answer",
    "opaque",
    "place_free",
    "public_list",
    "shield",
    "shield_event",
    "unprotected",
]
