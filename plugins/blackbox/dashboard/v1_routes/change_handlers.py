"""The v1 operations over the settings (and the person's kept prompt text), agent protection, permissions, asks and held
changes: parse the body as its public record, call the engine (``engine.asks``), and answer the record, a page, a
held change (428) or the error.

Usage::

    CHANGE_HANDLERS["permissions.set"](call)   # -> a JSON response

A change the engine holds for the person answers 428 ``{"approval": …}``; one it refuses answers 400
``invalid_request`` with the judge's words (413 ``too_large`` when they are more than the person can be shown). A
shield's own refusal keeps its words. An agent sees only its own permissions and asks, and its ask names the
process from the connection, never from the body.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from ... import approvals, engine, shields
from ...kernel import query_values
from ..approval_routes import companion_caller   # the ONE check of the app's process, shared with pairing
from . import answers
from .handlers import Call, launch_folder, own_agent, own_instance, served_to, view_one
from .scope import AGENT, OWNER

#: A shield refusal's status, as the v1 code the client maps.
# 409: not now (an editor not installed, Network Shield off); 403: the shield will not take it (a release code that does
# not lift the freeze) — the request is refused, the shield's words kept.
SHIELD_CODES = {400: "invalid_request", 403: "invalid_request", 404: "not_found", 409: "invalid_request", 413: "too_large"}


def record(call: Call, model: type) -> Any:
    """The body as *model*'s public record; a bad body answers 400 (raised for :func:`guarded`)."""
    try:
        return engine.models.read_record(model, json.loads(call.body or b"{}"))
    except (ValueError, RecursionError) as bad:   # BadRecord is a ValueError, as is a body that is not JSON
        raise _Refused(answers.error(call.request, 400, "invalid_request", str(bad) or "the body is not JSON",
                                     param=getattr(bad, "param", ""))) from None


class _Refused(Exception):
    def __init__(self, response: Any) -> None:
        self.response = response


def outcome(call: Call, result: Any, *, many: bool = False) -> Any:
    """A change's answer: its value (a page when *many*), held 428, refused 400 or too long 413."""
    if result.problems:
        return answers.error(call.request, 400, "invalid_request", "; ".join(result.problems))
    if result.too_long:
        return answers.error(call.request, 413, "too_large", "this change says more than the person can be shown")
    if result.approval is not None:
        return answers.held(result.approval)
    return answers.page(result.value, None) if many else answers.ok(result.value)


def guarded(work: Callable[[Call], Any]) -> Callable[[Call], Any]:
    """*work* with its refusals answered: a bad body, a shield's own words, a save that refused."""
    def handler(call: Call) -> Any:
        try:
            return work(call)
        except _Refused as refused:
            return refused.response
        except shields.ShieldApiError as refusal:   # the shield's own words, said on purpose
            return answers.error(call.request, refusal.status, SHIELD_CODES.get(refusal.status, "internal"),
                                 refusal.message)
        except engine.configuration.NotApplied as failed:   # decided, but the save itself refused it
            return answers.error(call.request, 400, "invalid_request", str(failed))
        except engine.configuration.NotRead as unread:   # never a guessed mode
            if unread.starting:   # not read YET: the engine is starting, not broken
                return answers.starting(call.request, str(unread))
            return answers.error(call.request, 503, "engine_unavailable", str(unread))
    return handler


@served_to(OWNER, AGENT)
def _permissions(call: Call) -> Any:
    agent = call.caller.agent if call.caller.scope == AGENT else call.query.get("agent") or None
    return answers.page(call.front.asks.permissions(agent), None)


def _set_permission(call: Call) -> Any:
    return outcome(call, call.front.asks.set_permission(record(call, engine.models.PermissionChange)), many=True)


def _request_permission(call: Call) -> Any:
    request = record(call, engine.models.AskRequest)
    try:
        return answers.ok(call.front.asks.ask(request, agent=call.caller.agent, pid=call.caller.pid,
                                              instance=own_instance(call), folder=launch_folder(call)))
    except engine.asks.NotAsked:
        return answers.error(call.request, 400, "invalid_request",
                             f"{request.capability} is not asked for: it is allowed or blocked for this agent",
                             param="capability")
    except KeyError:
        return answers.error(call.request, 400, "invalid_request", f"no capability {request.capability}",
                             param="capability")


def _answer_ask(call: Call) -> Any:
    result = call.front.asks.answer_ask(call.ident, record(call, engine.models.AskAnswer))
    return outcome(call, result) if result else answers.error(call.request, 404, "not_found", "no such open ask")


def _challenge(call: Call) -> Any:
    try:
        return answers.ok(call.front.asks.challenge(call.ident))
    except engine.asks.NotConfirmable as refused:
        return answers.error(call.request, 409, "approval_expired", str(refused))


def _confirm(call: Call) -> Any:
    confirmed = call.front.asks.confirm(call.ident)
    return answers.ok(confirmed) if confirmed else answers.error(call.request, 403, "approval_denied",
                                                                 "not confirmed: protection stays on")


def _answer_approval(call: Call) -> Any:
    """A companion app's signed answer. The caller's process is checked as the pairing route checks it, through the
    one :func:`companion_caller` (an agent's, automated or agent-scoped process is no app; DEC-314, AO1)."""
    answer = record(call, engine.models.ApprovalAnswer)
    not_waiting = _not_waiting(call, call.front.asks.approval(call.ident))
    if not_waiting is not None:
        return not_waiting
    caller = companion_caller(call.caller.asker, approvals.STORE)
    result = call.front.asks.answer_approval(call.ident, answer, caller)
    if result:
        return answers.ok(result)
    # WHY read again: the gate refuses an answer to a change answered meanwhile as it refuses a wrong proof (False).
    return _not_waiting(call, call.front.asks.approval(call.ident)) or answers.error(
        call.request, 403, "not_authorized", approvals.UPDATE_THE_APP if caller.outdated else
        "the answer's proof does not fit the paired companion app, or it was not sent by that app", param="proof")


def _not_waiting(call: Call, held: Any) -> Any:
    """The error for a held change that is not waiting for an answer (gone: 404; answered: 409), else None."""
    if held is None or held.state in ("denied", "expired"):
        return answers.error(call.request, 404, "not_found", "no such held change")
    if held.state != "waiting":
        return answers.error(call.request, 409, "invalid_request", "this change was already answered")
    return None


def _pair(call: Call) -> Any:
    """A companion app pairs its key: paired now, held for the person (428), or refused. Its process is checked by the
    one :func:`companion_caller` the old pairing route and :func:`_answer_approval` use (DEC-314, AO1)."""
    request = record(call, engine.models.PairingRequest)
    caller = companion_caller(call.caller.asker, approvals.STORE)
    result = call.front.asks.pair(request, caller)
    if result is None:
        return answers.error(call.request, 403, "not_authorized", approvals.UPDATE_THE_APP if caller.outdated else
                             "this key can not be paired: not a key, a proof that does not fit the key in force, or not "
                             "sent by the app", param="key")
    return outcome(call, result)


def _approval(call: Call) -> Any:
    found = call.front.asks.approval(call.ident)
    return answers.ok(found) if found else answers.error(call.request, 404, "not_found", "no such held change")


def _update_settings(call: Call) -> Any:
    """A settings change; one that names a sharing field is refused by name, in DEC-275's words (never applied)."""
    try:
        named = json.loads(call.body or b"{}")
    except ValueError:
        named = None
    sharing = next((name for name in engine.protection_settings.SHARING_FIELDS if isinstance(named, dict) and name in named), "")
    if sharing:
        return answers.error(call.request, 400, "invalid_request", engine.protection_settings.SHARING_REFUSED, param=sharing)
    change = record(call, engine.models.SettingsChange)
    try:
        return outcome(call, call.front.configuration.update_settings(change, call.front.wiring))
    except engine.models.BadRecord as bad:   # a field the record reads but the setting has no value for (a category)
        return answers.error(call.request, 400, "invalid_request", str(bad), param=bad.param)


def _shield_settings(call: Call) -> Any:
    form = call.front.configuration.shield_settings(call.ident)
    return answers.ok(form) if form else answers.error(call.request, 404, "not_found", "no such shield")


def _update_shield_settings(call: Call) -> Any:
    change = record(call, engine.models.ShieldSettingsChange)
    try:
        result = call.front.configuration.update_shield_settings(call.ident, change)
    except ValueError as bad:   # a key the shield's form has no field for
        return answers.error(call.request, 400, "invalid_request", str(bad), param="values")
    return outcome(call, result) if result else answers.error(call.request, 404, "not_found", "no such shield")


def _export_history(call: Call) -> Any:
    """One page of the person's history export (``engine.history.export``), with its total."""
    limit = query_values.whole_value(call.query.get("limit"), "limit")   # BadQueryValue: a 400 naming it
    items, next_cursor, total = engine.history.export(engine.history.MAX_EXPORT_PAGE if limit is None else limit,
                                                      call.query.get("cursor"))
    return answers.page(items, next_cursor, total=total)


def _protect_agent(call: Call) -> Any:
    result = call.front.configuration.protect_agent(call.ident, record(call, engine.models.AgentProtection))
    return outcome(call, result) if result else answers.error(call.request, 404, "not_found", "no such agent")


def _set_hooks(call: Call) -> Any:
    result = call.front.configuration.set_agent_hooks(call.ident, record(call, engine.models.AgentProtection))
    return outcome(call, result) if result else answers.error(call.request, 404, "not_found", "no such coding agent")


def _fieldless(call: Call, what: str) -> Any:
    """None for an empty body; else the 400 that refuses its first field by name (like every v1 body)."""
    try:
        body = json.loads(call.body or b"{}")
    except ValueError:
        body = None
    if isinstance(body, dict) and not body:
        return None
    extra = next(iter(body), "") if isinstance(body, dict) else ""
    return answers.error(call.request, 400, "invalid_request", f"{what} takes no fields", param=str(extra))


def _protect_all(call: Call) -> Any:
    """Protect every agent: it takes no fields."""
    refused = _fieldless(call, "protect-all")
    return refused if refused is not None else answers.ok(call.front.configuration.protect_all())


def _delete_prompt_text(call: Call) -> Any:
    """Delete every kept prompt text (``engine.history``): it takes no fields, and applies at once."""
    refused = _fieldless(call, "deleting the prompt text")
    return refused if refused is not None else answers.ok(engine.history.delete_prompt_text())


def _forget_agent(call: Call) -> Any:
    result = call.front.configuration.forget_custom(call.ident)
    return outcome(call, result) if result else answers.error(call.request, 404, "not_found",
                                                                 "no custom agent by that name is bound")


CHANGE_HANDLERS: dict[str, Callable[[Call], Any]] = {name: guarded(work) for name, work in {
    "settings.get": lambda call: answers.ok(call.front.configuration.settings(call.front.wiring)),
    "settings.update": _update_settings,
    "shields.settings": _shield_settings,
    "shields.update_settings": _update_shield_settings,
    "agents.protect": _protect_agent,
    "agents.set_hooks": _set_hooks,
    "agents.attach_coverage": lambda call: answers.ok(view_one(call, call.front.configuration.attach_coverage(),
                                                               engine.viewer.attach_coverage)),
    "agents.protect_all": _protect_all,
    "agents.forget": _forget_agent,
    "settings.delete_prompt_text": _delete_prompt_text,
    "settings.export_history": _export_history,
    "protection.get": lambda call: answers.ok(call.front.configuration.protection_state()),
    "protection.set": lambda call: outcome(call, call.front.configuration.set_protection(
        record(call, engine.models.ProtectionChange))),
    "threats.accept_listing": lambda call: outcome(call, call.front.configuration.accept_listing()),
    "permissions.list": _permissions,
    "permissions.set": _set_permission,
    "permissions.requests": served_to(OWNER, AGENT)(
        lambda call: answers.page(call.front.asks.asks(own_agent(call), own_instance(call)), None)),
    "permissions.request": _request_permission,
    "permissions.answer": _answer_ask,
    "approvals.waiting": lambda call: answers.page(call.front.asks.approvals_waiting(), None),
    "approvals.get": _approval,
    "approvals.answer": _answer_approval,
    "approvals.challenge": _challenge,
    "approvals.confirm": _confirm,
    "approvals.pairing": lambda call: answers.ok(call.front.asks.pairing()),
    "approvals.pair": _pair,
}.items()}

__all__ = ["CHANGE_HANDLERS", "SHIELD_CODES", "guarded", "outcome", "record"]
