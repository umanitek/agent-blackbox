"""The records of a shield's events report (moved out of ``contract.py`` unchanged).

A shield's ``events()`` answers :class:`ShieldEvent` records: the story of one event, what to do,
its facts and the timeline of the agent session around it. ``contract.py`` re-exports them, so
callers keep importing them from the contract. :func:`event_id` names one event (DEC-290's one-event read).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .json_records import JsonValue, _record_json


@dataclass(frozen=True)
class TimelineStep:
    """One step of the session around an event (model call, tool call, file read …)."""

    type: str
    ts: float
    tool: str
    label: str
    result: str = ""
    threats: tuple[str, ...] = ()
    threat_titles: tuple[str, ...] = ()
    this: bool = False

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class SessionSummary:
    """The agent session an event happened in."""

    id: str
    agent: str
    model: str
    start: str
    end: str
    status: str
    steps: int

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class EventFact:
    """One labelled fact of an event; *mono* shows the value in a fixed-width font. *identity*: the value says WHICH
    thing happened (the kind of change, the program, the account, the agent) — it is in the event's id (:func:`event_id`)
    as a mono value is, while a fact in Blackbox's own words (a decision, a session's progress) is not."""

    label: str
    value: str
    mono: bool = False
    identity: bool = False

    def as_json(self) -> dict[str, JsonValue]:
        return {name: value for name, value in _record_json(self).items() if name != "identity"}   # only the id reads it


@dataclass(frozen=True)
class ShieldEvent:
    """One event of a shield's local report: the story, what to do, the facts and the timeline.

    *story* is HTML-safe text with a few bold spans; the shield writes it, the page
    renders it as given (no shield prose in JavaScript).
    """

    ts: float
    identifier: str
    title: str
    severity: str
    outcome: str
    tool: str
    command: str
    asked: str
    logo: str
    story: str
    session: SessionSummary
    what_to_do: tuple[str, ...] = ()
    facts: tuple[EventFact, ...] = ()
    timeline: tuple[TimelineStep, ...] = ()

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


#: An event id's length (hex).
EVENT_ID_CHARS = 16


def event_id(shield_id: str, event: ShieldEvent) -> str:
    """The id of one event of *shield_id*'s report: a short sha256 of the shield, the event's time (``repr``), its rule
    identifier, tool, command, its session's id and the values of its data and identity facts (``mono``: a path, a
    command, the rule, a host; ``identity``: the kind of change, the program, the account, the agent). WHY the identity
    facts (review of fa769ecfa9): a file created and removed in one second, or two programs refused on one path, differ
    only there, and shared one id. WHY only those facts: the others are Blackbox's prose about the event, and some move while it is read —
    Trader's Session line (status, step count) and its warning signs — which gave one event a new id as its session
    grew, and the one-event read 404'd on an id the list had just given; the data facts keep two changes of one second
    on different paths apart. WHY never its place: the list shifts as events arrive and logs
    are trimmed, so a read by place could answer another event (DEC-290, as an occurrence for a finding, an entry_id
    for a timeline entry). WHY not the request, the title or the story: the request is the person's own words, and
    prose is reworded between versions (R5 rebuilt Trader's story) — the id must outlive both. The ONE id: the v1
    list (``ShieldEvent.event_id``) and the one-event read both use this.

        event_id("files", event)   # "3f9a…", 16 hex digits
    """
    seed = "\x1f".join((shield_id, repr(float(event.ts)), event.identifier, event.tool, event.command, event.session.id,
                        *(fact.value for fact in event.facts if fact.mono or fact.identity)))
    return hashlib.sha256(seed.encode("utf-8", "surrogatepass")).hexdigest()[:EVENT_ID_CHARS]

