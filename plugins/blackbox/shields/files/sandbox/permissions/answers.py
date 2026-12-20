"""The person's answer to a permission request (``permission-requests`` / ``permission-answer``).

* **Allow once** — a broker's permission: a single-use grant bound to the exact request
  (:mod:`.grants`, 120 s); a profile's permission: a one-launch profile the agent's launcher takes
  at its next start (the Hermes agent: its next command); a broker that acts on the answer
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
from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import Worded, named
from .....kernel.settings import write_settings
from ....shield_api import ShieldApiError
from . import grants, requests
from .catalogue import BY_ID
from .model import Choice, Mode, OnceGrant, PermissionRequest, Route, Rule, Scope
from .section import SECTION, as_section, current

logger = logging.getLogger(__name__)
#: What Blackbox does when the person allows a request it must act on itself: a profile's one-launch
#: grant, or a broker that acts at once (stopping a process) — the facade's ``act_on``.
Act = Callable[[PermissionRequest], None]


def choices(request: PermissionRequest) -> list[str]:
    """The answers offered for *request* (AppleScript: never "always", F5)."""
    allowed = Mode.ALLOW in BY_ID[request.permission].modes
    return [Choice.ONCE.value] + ([Choice.ALWAYS.value] if allowed else []) + [Choice.KEEP_BLOCKED.value]


#: Who asked, when Blackbox could not tell which agent it was (a refusal seen with no agent name).
UNKNOWN_AGENT = "An agent"


def asker(request: PermissionRequest) -> str:
    """Who asks, in the words every screen shows: the agent's product name ("Claude Code"), or
    :data:`UNKNOWN_AGENT` when the agent is not known — never a blank (the companion app's dialog
    reads "An agent in <project> wants to use …" too) — with " in <project>" when it is known."""
    name = product_name(request.agent) if request.agent else UNKNOWN_AGENT
    return name + (f" in {request.project}" if request.project else "")


def row(request: PermissionRequest) -> dict[str, Any]:
    """One request as the ``permission-requests`` read shows it."""
    permission = BY_ID[request.permission]
    return {"id": request.id, "permission": request.permission, "name": permission.name, "cost": permission.cost,
            "agent": request.agent, "agent_name": product_name(request.agent) if request.agent else UNKNOWN_AGENT, "instance": request.instance,
            "project": request.project, "what": request.what, "detail": request.detail, "created": request.created,
            "choices": choices(request),
            "text": f"{asker(request)} wants to use {permission.name}."}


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
    who = asker(replace(request, project=named(request.project)))
    how = "once" if choice is Choice.ONCE else "from now on"
    quoted = f' ("{named(request.what)}")' if request.what else ""
    return [Worded(f"Let {who} use {BY_ID[request.permission].name} {how}{quoted}", [request.project, request.what])]


def answer(body: Mapping[str, Any], act: Act) -> dict[str, Any]:
    """Applies the person's answer (see the module doc); answers ``{"answered": id, "choice": …}``."""
    request, choice = _request(body)
    permission = BY_ID[request.permission]
    if choice is Choice.ALWAYS:
        scope = Scope(agent=request.agent, project=request.project)
        now = current()
        kept = tuple(each for each in now.rules if (each.permission, each.scope) != (request.permission, scope))
        result = write_settings({SECTION: as_section(replace(now, rules=kept + (Rule(request.permission, Mode.ALLOW, scope),)))})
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
    return {"requests": [row(each) for each in requests.pending()]}


__all__ = ["Act", "answer", "choices", "read", "requested", "row", "weakening"]
