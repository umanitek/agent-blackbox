"""The person's answer to a permission request (``permission-requests`` / ``permission-answer``).

* **Allow once** — a broker's permission: a single-use grant bound to the exact request
  (:mod:`.grants`, 120 s); a profile's permission: a one-launch profile the agent's launcher takes
  at its next start (never offered to the Hermes agent, :func:`choices`); a broker that acts on the answer
  (stopping a process): done now. Both are handed to *act* (the facade's ``act_on``, so this
  package never imports the facade);
* **Always for this agent here** (F3) — a rule: this permission allowed for this agent in this
  project, written like any other rule;
* **Keep blocked** — nothing changes; the same instance is not asked again for a while.

Allow once and Always turn protection up for the agent, so the approval gate holds them (428)
until the person confirms in the companion app (its signed answer) or with their password; Keep
blocked is applied at once. The dialog's words are built here from the stored request and the
catalogue; the agent's own words appear only as the quoted ``what``, at most 200 characters.
AppleScript is offered "once" and "keep blocked" only (F5).

Usage::

    answer({"id": "…", "choice": "once"}, act=sandbox.act_on)
"""

from __future__ import annotations

import logging
import time
from dataclasses import replace
from typing import Any, Callable, Mapping

from ..... import audit
from .....kernel.agent_hosts import HERMES_ID, UNKNOWN_AGENT, product_name
from .....kernel.display_safety import Worded, named
from .....kernel.settings import write_settings
from ....shield_api import ShieldApiError
from . import grants, requests
from .catalogue import BY_ID
from .model import Choice, Mode, OnceGrant, PermissionRequest, Route, Rule, Scope, target_lasts, target_words
from .section import SECTION, as_section, current

logger = logging.getLogger(__name__)
#: What Blackbox does when the person allows a request it must act on itself: a profile's one-launch
#: grant, or a broker that acts at once (stopping a process) — the facade's ``act_on``.
Act = Callable[[PermissionRequest], None]


def choices(request: PermissionRequest) -> list[str]:
    """The answers offered for *request*: once, this agent type, every agent, deny, and ``always`` (F3). A permission
    that is never allowed for good (AppleScript, F5) offers once and deny only; a request from an agent Blackbox could
    not name offers no "this agent type", so an unknown agent never becomes every agent. The Hermes agent is not offered
    "once" for what the profile holds: the shell it starts by itself at each session would take the one-launch profile,
    never the command the person allowed (BB-355)."""
    # A permission not offered yet takes no rule (the writer refuses one), so it is never offered for good either.
    permission = BY_ID[request.permission]
    if Mode.ALLOW not in permission.modes or not permission.controllable \
            or (request.target and not target_lasts(permission.targets, request.target)):
        return [Choice.ONCE.value, Choice.KEEP_BLOCKED.value]
    named_agent = [Choice.AGENT.value] if request.agent else []
    once = [] if request.agent == HERMES_ID and permission.route is Route.PROFILE else [Choice.ONCE.value]
    return [*once, *named_agent, Choice.ALL.value, Choice.KEEP_BLOCKED.value, *([Choice.ALWAYS.value] if request.agent else [])]


def _rule_scope(request: PermissionRequest, choice: Choice, in_project: bool) -> Scope:
    """Where a lasting allow applies: ``always`` this agent in this project (F3); ``agent`` this agent type and ``all``
    every agent, in every project unless *in_project* (the project tick) keeps them to the request's project."""
    if choice is Choice.ALWAYS:
        return Scope(agent=request.agent, project=request.project)
    project = request.project if in_project else ""
    return Scope(agent=request.agent if choice is Choice.AGENT else "", project=project)


#: The lasting answers: each writes a rule (:func:`_rule_scope`).
LASTING = (Choice.AGENT, Choice.ALL, Choice.ALWAYS)


def asker(request: PermissionRequest) -> str:
    """Who asks, in the words every screen shows: the agent's product name ("Claude Code"), or
    the kernel's ``UNKNOWN_AGENT`` ("An AI agent") when the agent is not known — never a blank, and the one word
    every surface and the read-only viewer use — with " in <project>" when it is known."""
    name = product_name(request.agent) if request.agent else UNKNOWN_AGENT
    return name + (f" in {request.project}" if request.project else "")


def offered(request: PermissionRequest) -> list[dict[str, str]]:
    """The answers a person is shown for *request*, in the words every client uses (the dashboard, a companion app, a
    notification): Allow once, Allow for <agent>, Allow for every agent, Deny. ``always`` (F3) stays answerable for an
    older client but is not offered: the project choice (:func:`row`'s ``project_choice``) says the same."""
    labels = {Choice.ONCE.value: "Allow once", Choice.AGENT.value: f"Allow for {product_name(request.agent)}" if request.agent else "",
              Choice.ALL.value: "Allow for every agent", Choice.KEEP_BLOCKED.value: "Deny"}
    return [{"choice": each, "label": labels[each]} for each in choices(request) if labels.get(each)]


def row(request: PermissionRequest) -> dict[str, Any]:
    """One request as the ``permission-requests`` read shows it: what it is, who asks, the answers offered
    (:func:`offered`), the ``default`` one (this agent type when it is known, else once), and ``project_choice`` (the
    project a lasting allow may be kept to, "" when there is none)."""
    answers = offered(request)
    lasting = any(each["choice"] in (Choice.AGENT.value, Choice.ALL.value) for each in answers)
    permission = BY_ID[request.permission]
    return {"id": request.id, "permission": request.permission, "name": permission.name, "cost": permission.cost,
            "agent": request.agent, "agent_name": product_name(request.agent) if request.agent else UNKNOWN_AGENT, "instance": request.instance,
            "project": request.project, "what": request.what, "claim": request.claim, "detail": request.detail,
            "created": request.created,
            "choices": choices(request), "answers": answers,
            "default": Choice.AGENT.value if request.agent and lasting else Choice.ONCE.value,
            "project_choice": request.project if lasting else "",
            "target": request.target,
            "text": f"{asker(request)} wants to use {permission.name}" + (f" for {named(target_words(BY_ID[request.permission].targets, request.target))}" if request.target else "") + "."
                    + _claimed(request)}


def _claimed(request: PermissionRequest) -> str:
    """The agent's own words, marked as its claim (review, security 9: the prompt was the agent's text), or ""."""
    return f' It says: "{named(request.claim)}" (its own words: Blackbox did not check them).' if request.claim else ""


def _request(body: Mapping[str, Any]) -> tuple[PermissionRequest, Choice]:
    request = requests.get(str(body.get("id") or ""))
    if request is None:
        raise ShieldApiError(404, "no such request (it was answered or it expired)")
    choice = next((each for each in Choice if each.value == body.get("choice")), None)
    if choice is None or choice.value not in choices(request):
        raise ShieldApiError(400, f"answer with one of: {', '.join(choices(request))}")
    return request, choice


def weakening(body: Mapping[str, Any]) -> list[str]:
    """Allow once / Always wait for the person; the words come from the request and the catalogue."""
    try:
        request, choice = _request(body)
    except ShieldApiError:
        return []
    if choice is Choice.KEEP_BLOCKED:
        return []
    quoted = f' ("{named(request.what)}")' if request.what else ""
    if request.claim:   # the agent's own words, never quoted as Blackbox's (review, security 9)
        quoted = f' (it says: "{named(request.claim)}")'

    name = BY_ID[request.permission].name + (f" for {named(target_words(BY_ID[request.permission].targets, request.target))}" if request.target else "")
    if choice is Choice.ONCE or choice is Choice.ALWAYS:
        who, how = asker(replace(request, project=named(request.project))), "once" if choice is Choice.ONCE else "from now on"
        return [Worded(f"Let {who} use {name} {how}{quoted}", [request.project, request.what, request.target])]
    scope = _rule_scope(request, choice, bool(body.get("project")))
    who = (product_name(scope.agent) if scope.agent else "every agent") + (f" in {named(scope.project)}" if scope.project else "")
    where = "" if scope.project else " in every project"
    return [Worded(f"Let {who} use {name}{where} from now on{quoted}", [request.project, request.what, request.target])]


def answer(body: Mapping[str, Any], act: Act) -> dict[str, Any]:
    """Applies the person's answer (see the module doc); answers ``{"answered": id, "choice": …}``."""
    request, choice = _request(body)
    permission = BY_ID[request.permission]
    if choice in LASTING:
        scope = _rule_scope(request, choice, bool(body.get("project")))
        now = current()
        allowed = Rule(request.permission, Mode.ALLOW, scope, target=request.target)
        kept = tuple(each for each in now.rules if each.identity != allowed.identity)
        result = write_settings({SECTION: as_section(replace(now, rules=kept + (allowed,)))})
        if not result.get("ok"):
            raise ShieldApiError(400, "; ".join(result.get("errors") or ["the permission could not be saved"]))
        if permission.acts_on_answer:
            act(request)
    elif choice is Choice.ONCE:
        if permission.route in (Route.BROKER, Route.HOOK) and not permission.acts_on_answer:   # HOOK: unchecked-packages (FIX-0619)
            grants.grant(OnceGrant(request.permission, Scope(agent=request.agent, project=request.project), request.digest,
                                   time.time() + grants.ONCE_SECONDS))
        else:
            act(request)
    else:
        requests.keep_blocked(request)
    requests.take(request.id)
    _audit(request, choice)
    return {"answered": request.id, "choice": choice.value}


def _audit(request: PermissionRequest, choice: Choice) -> None:
    try:
        audit.record_for(audit.SANDBOX_RECORDER, event="permission_answered", workspace=request.project,
                         detail={"permission": request.permission, "agent": request.agent, "session_id": request.instance,
                                 "choice": choice.value})
    except Exception:   # health: allow BLE001 -- the answer is applied; a failed record is logged
        logger.warning("blackbox: a permission answer was not recorded", exc_info=True)


def requested(request: PermissionRequest) -> None:
    """The audit row of a new request (``permission_requested``)."""
    try:
        audit.record_for(audit.SANDBOX_RECORDER, event="permission_requested", workspace=request.project,
                         detail={"permission": request.permission, "agent": request.agent, "session_id": request.instance})
    except Exception:   # health: allow BLE001 -- the request stands; a failed record is logged
        logger.warning("blackbox: a permission request was not recorded", exc_info=True)


def read(_context: Any, _params: Mapping[str, str]) -> dict[str, Any]:
    """The ``permission-requests`` read: the open requests, and ``held_back`` — each instance's permission Blackbox
    stopped asking about after several denials, as one line for the person (security review A3)."""
    held = [{"agent": each.agent, "instance": each.instance, "permission": each.permission, "asked": each.asked,
             "until": each.until,
             "text": f"{product_name(each.agent) if each.agent else UNKNOWN_AGENT} asked for {each.asked} "
                     f"{BY_ID[each.permission].name}; Blackbox stopped asking for {requests.COOLDOWN_SECONDS // 60} minutes "
                     "and refuses them meanwhile."} for each in requests.held_back()]
    return {"requests": [row(each) for each in requests.pending()], "held_back": held}


__all__ = ["LASTING", "Act", "answer", "choices", "offered", "read", "requested", "row", "weakening"]
