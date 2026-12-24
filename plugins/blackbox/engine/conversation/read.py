"""Reading the conversation around ONE finding occurrence through v1 (DEC-290, design §16.3; privacy review L1, L2, (b); security review
S2, S3). The order is the contract:

1. the occurrence (privacy review L1): keyed on its own id, never the threat's identifier; a row written before occurrences
   existed has none and is never served here (could not tell which session: the protective branch);
2. the caller (L2): an owner whose ancestry could not be read is refused (``caller_unverified``);
3. the person's switch (``setting.serving``): ``on`` serves any owner program, ``this-dashboard`` only the page the
   engine served (its paired browser's cookie as well as the bearer: security review S1), ``off`` nobody
   (``conversation_text_off``) — a consent setting, not a lock against the person's own programs (S2);
4. the audit row, BEFORE the text is served: which occurrence, which caller class, the asking program and its
   arguments (bounded, secrets removed: S3), when — never the text. When it can not be written, the read is refused
   (a read nobody can see did not happen). Repeat reads of one occurrence by one caller within an hour are combined:
   the first is written, the next written after the hour carries how many it stands for (so reads can not push
   security records out of the size-capped log);
5. the answer (``no-store``, as every v1 answer): the finding and its turns.

Usage::

    read.finding_conversation(occurrence, include=True, verified=True, dashboard_page=False, program="/x", pid=4242)
    # -> models.FindingConversation, or raises read.Refused(status, code, words)
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Optional

from .. import models
from .setting import allows, serving

READ_EVENT = "sdk.conversation_read"
#: Repeat reads of one occurrence by one caller within this window are one audit row.
REPEAT_SECONDS = 60 * 60
#: How much of the asking program's arguments the audit row keeps (secrets removed first).
MAX_ARGUMENTS = 400
#: An occurrence's id: 128 random bits as hex (``audit.FindingRow.occurrence``); anything else names none.
OCCURRENCE = re.compile(r"[0-9a-f]{32}")
#: A timeline entry's id: 16 hex characters (``agent_hooks.instances.ENTRY_ID_CHARS``); anything else names none.
ENTRY = re.compile(r"[0-9a-f]{16}")
#: The most entries one kept-prompts read names: the old with-text timeline read's own bound (500 entries a page).
MAX_KEPT_PROMPTS = 500
#: The most entries one audit row names. WHY: an id and its comma are 17 characters and the audit keeps 2000 of a
#: text, so one row for a whole batch named about 117 of 500 (review BB1): each row names at most this many.
ENTRIES_PER_ROW = 100
_ROLES = ("user", "assistant", "system", "tool")
_seen: dict[tuple[tuple[tuple[str, str], ...], str, str], tuple[float, int]] = {}
_seen_lock = threading.Lock()


#: The answer when the read's audit row could not be written.
_UNRECORDED_WORDS = "the read could not be recorded, so it is not served"


class Refused(Exception):
    """The read is refused: an HTTP *status*, the v1 *code* and the words to say."""

    def __init__(self, status: int, code: str, words: str) -> None:
        super().__init__(words)
        self.status, self.code, self.words = status, code, words


@dataclass(frozen=True)
class Asker:
    """Who asks: verified (its parents could be read), whether it is the engine's own page, its program and pid, and
    the SDK it named (``python/0.1.0``; "" none)."""

    verified: bool
    dashboard_page: bool
    program: str = ""
    pid: int = 0
    client: str = ""


def _arguments(pid: int) -> str:
    from ... import agent_hooks, audit
    words = agent_hooks.process_facts.arguments(pid)
    return audit.sanitize_text(" ".join(words), MAX_ARGUMENTS) if words else "(could not be read)"


def _audited(subject: dict[str, str], asker: Asker) -> bool:
    """Write the read's audit row (module doc, 4) naming *subject* (what was read: a finding occurrence, or an
    instance's kept-prompt entry, with its ``kind``); False when it could not be written."""
    from ... import audit
    caller = "dashboard-page" if asker.dashboard_page else "owner-program"
    key, now = (tuple(sorted(subject.items())), caller, asker.program), time.time()
    with _seen_lock:
        first, count = _seen.get(key, (0.0, 0))
        if first and now - first < REPEAT_SECONDS:
            _seen[key] = (first, count + 1)
            return True
    written = audit.record_strict(READ_EVENT, {**subject, "caller": caller, "program": asker.program,
                                               "client": asker.client, "arguments": _arguments(asker.pid),
                                               "repeats": count})
    if written:
        with _seen_lock:
            _seen[key] = (now, 0)
    return written


def page_read(route: str, count: int) -> bool:
    """Write the audit row of Blackbox's own page reading *count* conversations on the old route *route* (kind
    ``old-route``; review CI2), as every conversation read writes one first; False when it could not be written (then
    the route shows nothing: a read nobody can see did not happen, DEC-290). Repeats are counted on one row."""
    page = Asker(verified=True, dashboard_page=True, program="Blackbox's dashboard page")
    return _audited({"route": route, "count": str(count), "kind": "old-route"}, page)


def _turns(context: Any) -> tuple[models.ConversationTurn, ...]:
    turns = context.get("turns") if isinstance(context, dict) else None
    return tuple(models.ConversationTurn(role=str(turn.get("role")) if turn.get("role") in _ROLES else "user",
                                         text=str(turn.get("text") or ""))
                 for turn in turns or () if isinstance(turn, dict))


def _allowed(asker: Asker) -> Optional[Refused]:
    if not asker.verified:
        return Refused(403, "caller_unverified", "Blackbox could not tell which program asks: no conversation text")
    served = serving()
    if not allows(dashboard_page=asker.dashboard_page, served=served):
        return Refused(403, "conversation_text_off",
                       "The person has not let this program read conversation text (their switch: " + served + ")")
    return None


def finding_conversation(occurrence: str, *, include: bool, asker: Asker) -> models.FindingConversation:
    """The finding met as *occurrence*, with its conversation when *include* and allowed (module doc)."""
    from ... import audit
    from ..verdicts import to_finding
    row = audit.finding_by_occurrence(occurrence) if OCCURRENCE.fullmatch(occurrence or "") else None
    if row is None:
        raise Refused(404, "not_found", "no finding occurrence by that id")
    finding = to_finding(audit.FindingRow.of(row))
    if not include:
        return models.FindingConversation(finding=finding)
    refused = _allowed(asker)
    if refused is not None:
        raise refused
    if not _audited({"occurrence": occurrence, "kind": "finding"}, asker):
        raise Refused(503, "engine_unavailable", _UNRECORDED_WORDS)
    context = row.get("context") if isinstance(row.get("context"), dict) else {}
    return models.FindingConversation(finding=finding, included=True, conversation=_turns(context),
                                      tool_input=str(context.get("input") or ""), tool_result=str(context.get("result") or ""),
                                      truncated=context.get("truncated") is True)


def kept_prompt(instance: str, entry: str, *, asker: Asker) -> models.KeptPrompt:
    """The prompt kept as *entry* of agent *instance* (``agent_hooks.entry_id``), through the same order as a finding's
    conversation: the caller, the switch, the audit row first (kind ``kept-prompt``), then the text. Only while its
    own recording is on (privacy review R1): recording off, no such entry or no kept text is 404."""
    from ... import agent_hooks
    refused = _allowed(asker)
    if refused is not None:
        raise refused
    found = agent_hooks.tracking.kept_prompt(instance, entry) if instance and entry else None
    if found is None:
        raise Refused(404, "not_found", "no kept prompt by that entry (or prompt-text recording is off)")
    if not _audited({"instance": instance, "entry": entry, "kind": "kept-prompt"}, asker):
        raise Refused(503, "engine_unavailable", _UNRECORDED_WORDS)
    at, text = found
    return models.KeptPrompt(instance=instance, entry=entry, at=at, text=text)


def kept_prompts(instance: str, entries: tuple[str, ...], *, asker: Asker) -> tuple[models.KeptPrompt, ...]:
    """Each of *entries* (timeline ids, at most :data:`MAX_KEPT_PROMPTS`) of agent *instance* that holds kept text, in
    the order asked, each once, through the one-entry read's order: the caller, the switch, then the audit rows (kind
    ``kept-prompts``: the instance and up to :data:`ENTRIES_PER_ROW` of the entries served each, together every one),
    ALL written before any text: one that can not be written is 503. Recording off is 404, as for one entry;
    an entry with no kept text, or none by that id, is left out (no row when nothing is served)."""
    from ... import agent_hooks
    refused = _allowed(asker)
    if refused is not None:
        raise refused
    wanted = tuple(dict.fromkeys(entry for entry in entries if ENTRY.fullmatch(entry)))[:MAX_KEPT_PROMPTS]
    found = agent_hooks.tracking.kept_prompts(instance, wanted) if instance else None
    if found is None:
        raise Refused(404, "not_found", "prompt-text recording is off: no kept prompt is served")
    served = tuple(entry for entry in wanted if entry in found)
    parts = [served[at:at + ENTRIES_PER_ROW] for at in range(0, len(served), ENTRIES_PER_ROW)]
    if not all(_audited({"instance": instance, "entries": ",".join(part), "kind": "kept-prompts"}, asker) for part in parts):
        raise Refused(503, "engine_unavailable", _UNRECORDED_WORDS)
    return tuple(models.KeptPrompt(instance=instance, entry=entry, at=found[entry][0], text=found[entry][1])
                 for entry in served)


def prompt_text_state() -> models.PromptTextState:
    """Whether the person's prompt text is kept, since when and how many entries still hold some
    (``agent_hooks.prompt_text.status``, what the dashboard's ``GET /api/agent-instances/prompt-text`` answers); never
    a prompt's text, so no switch gates it."""
    from ... import agent_hooks
    found = agent_hooks.prompt_text.status()
    return models.PromptTextState(recording=bool(found.recording), days=int(found.days), stored=int(found.stored),
                                  since=float(found.since), statement=str(found.statement))


def shield_event(shield_id: str, event: str, *, asker: Asker, playground: bool = False) -> models.ShieldEvent:
    """One event of *shield_id*'s report by its ``event_id`` (``shields.event_id``), WHOLE: the person's request
    (``asked``) and its story (which never quotes the request), which a list never serves. Through the same order as
    a finding's conversation: the caller, the switch, the event (404 when the shield has no event by that id), the audit row
    first (kind ``shield-event``: the shield and the event id, never the text), then the answer. *playground* (the
    owner's read while sandbox mode is on; the caller decides both, as for the list): an id no real event has is
    looked for among the Playground's tests too (the sandbox's own logs), and one found is marked ``sandbox``; its
    audit row still goes to the real log, where the person sees every read."""
    from ... import audit
    from .. import readings
    refused = _allowed(asker)
    if refused is not None:
        raise refused
    found, sandbox = _event_by_id(shield_id, event), False
    if found is None and playground:
        with audit.sandbox_run():
            found, sandbox = _event_by_id(shield_id, event), True
    if found is None:
        raise Refused(404, "not_found", "no event of that shield by that id")
    if not _audited({"shield": shield_id, "event": event, "kind": "shield-event"}, asker):
        raise Refused(503, "engine_unavailable", _UNRECORDED_WORDS)
    return readings.shield_event_record(found, shield_id, whole=True, sandbox=sandbox)


def _event_by_id(shield_id: str, event: str) -> Any:
    """*shield_id*'s event (``shields.ShieldEvent``) whose ``event_id`` is *event*, in the logs this block reads
    (the real ones, or the sandbox's inside ``audit.sandbox_run``); None when none is."""
    from ... import shields
    return next((each for each in (shields.events(shield_id) if shield_id and event else ())
                 if shields.event_id(shield_id, each) == event), None)


__all__ = ["ENTRY", "MAX_ARGUMENTS", "MAX_KEPT_PROMPTS", "READ_EVENT", "REPEAT_SECONDS", "Asker", "Refused",
           "finding_conversation", "kept_prompt", "kept_prompts", "prompt_text_state", "shield_event"]
