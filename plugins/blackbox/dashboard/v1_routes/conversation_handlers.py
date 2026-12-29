"""The v1 reads of conversation text (DEC-290, design §16): one finding occurrence, and (``include=conversation``)
the conversation around it; a prompt the person kept, by its timeline entry; one shield event whole (its request and
story). Each is served by ``engine.conversation`` in its fixed order — the caller, the person's switch, what is read,
the audit row, then the answer.

Usage::

    CONVERSATION_HANDLERS["findings.occurrence"](call)   # -> a JSON response

Owner only (the route table's scope, and each handler's own :func:`handlers.served_to`: a route opened to another
scope later still answers only the owner). "The page the engine served" is the paired browser's cookie as well as the
bearer (``session_gate.paired_browser``: security review S1).
"""

from __future__ import annotations

from typing import Any, Callable

from ... import engine
from ..session_gate import paired_browser
from . import answers
from .handlers import Call, served_to
from .scope import OWNER


def _served(read: Callable[[], Any], call: Call) -> Any:
    """*read*'s record as the answer, or the refusal it raised as its error answer."""
    try:
        return answers.ok(read())
    except engine.conversation.Refused as refused:
        return answers.error(call.request, refused.status, refused.code, refused.words)


def _asker(call: Call) -> Any:
    return engine.conversation.Asker(verified=call.caller.verified, dashboard_page=paired_browser(call.request),
                                     program=call.caller.program, pid=call.caller.pid, client=call.caller.client)


def _occurrence(call: Call) -> Any:
    include = (call.query.get("include") or "") == "conversation"
    return _served(lambda: engine.conversation.finding_conversation(call.ident, include=include, asker=_asker(call)),
                   call)


def _watch(call: Call) -> Any:
    found = engine.findings.watch_suggestion(call.ident)
    return answers.ok(found) if found is not None else answers.error(call.request, 404, "not_found",
                                                                     "no finding occurrence by that id")


def _missing(call: Call, name: str) -> Any:
    """The answer for a read whose required query parameter *name* was not given: 400 naming it, never a 404."""
    return answers.error(call.request, 400, "invalid_request", f"{name} is required", param=name)


def _kept_prompt(call: Call) -> Any:
    entry = call.query.get("entry") or ""
    if not entry:
        return _missing(call, "entry")
    return _served(lambda: engine.conversation.kept_prompt(call.ident, entry, asker=_asker(call)), call)


def _kept_prompts(call: Call) -> Any:
    """Several kept prompts of one instance: ``entries`` is required, timeline ids separated by commas, at most
    ``engine.conversation.MAX_KEPT_PROMPTS`` — anything else is 400 naming it, before the switch is asked."""
    raw = call.query.get("entries") or ""
    if not raw:
        return _missing(call, "entries")
    entries = tuple(raw.split(","))
    if len(entries) > engine.conversation.MAX_KEPT_PROMPTS or not all(map(engine.conversation.ENTRY.fullmatch, entries)):
        return answers.error(call.request, 400, "invalid_request", "entries is at most "
                             f"{engine.conversation.MAX_KEPT_PROMPTS} timeline entry ids, separated by commas",
                             param="entries")
    try:
        return answers.page(engine.conversation.kept_prompts(call.ident, entries, asker=_asker(call)), None)
    except engine.conversation.Refused as refused:
        return answers.error(call.request, refused.status, refused.code, refused.words)


def _shield_event(call: Call) -> Any:
    event = call.query.get("event") or ""
    if not event:
        return _missing(call, "event")
    # The Playground's tests go to the owner only (the route is the owner's; said here too, as the list's handler does).
    playground = call.front.playground_shown(owner=call.caller.scope == engine.contract.OWNER)
    return _served(lambda: engine.conversation.shield_event(call.ident, event, asker=_asker(call), playground=playground),
                   call)


CONVERSATION_HANDLERS: dict[str, Callable[[Call], Any]] = {name: served_to(OWNER)(work) for name, work in {
    "findings.occurrence": _occurrence, "findings.watch": _watch, "agents.kept_prompt": _kept_prompt,
    "agents.kept_prompts": _kept_prompts,
    "agents.prompt_text": lambda call: answers.ok(engine.conversation.prompt_text_state()),
    "shields.event": _shield_event}.items()}
