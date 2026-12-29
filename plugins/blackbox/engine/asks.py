"""The engine's permissions, asks and held changes: each capability's setting, an agent's ask and the person's answer,
and the changes waiting for the person (``shields`` front, ``approvals``).

Usage::

    permissions(agent="codex")                              # -> tuple[models.Permission]
    set_permission(models.PermissionChange(...))            # -> changes.Outcome (value: tuple[models.Permission])
    asks(agent=None); ask(models.AskRequest(...), agent="codex", pid=4242)   # -> tuple[models.Ask] / models.Ask
    answer_ask("r-1", models.AskAnswer(answer="once"))      # -> changes.Outcome (value: models.Ask)
    approvals_waiting(); approval("a1b2…")                  # -> tuple[models.Approval] / models.Approval
    pairing(); pair(models.PairingRequest(key=...), caller)  # -> models.Pairing / changes.Outcome | None

A loosening (a capability allowed, an ask answered once or always) goes through :func:`changes.through_approvals`:
judged and held as the dashboard's gate holds the same change on its File Shield route. ``deny`` maps to the
shield's ``keep-blocked`` and applies at once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from . import models
from .changes import Outcome, approval_record, judged_as, through_approvals

if TYPE_CHECKING:   # imported lazily inside the functions
    from .. import approvals, shields

FILES = "file-shield"
#: The public answer to an ask, as the shield's choice (``always`` keeps its meaning: this agent in this project).
CHOICES = {"once": "once", "agent": "agent", "all": "all", "always": "always", "deny": "keep-blocked"}
#: The answers a ``project`` flag may keep to the ask's project (a lasting allow for an agent type or for every agent).
PROJECT_SCOPED = frozenset({"agent", "all"})
#: The shield's offered choices as the public answers (its ``keep-blocked`` is ``deny``; ``always`` is not offered).
_OFFERED = {"once": "once", "agent": "agent", "all": "all", "keep-blocked": "deny"}


class NotAsked(Exception):
    """The capability is not on "ask" for this agent (it is allowed, or blocked): nobody was asked."""


def permissions(agent: Optional[str] = None) -> tuple[models.Permission, ...]:
    from .. import shields
    return tuple(models.Permission(capability=row.id, mode=row.mode, agent=agent) for row in shields.front.permission_modes(agent=agent))


def set_permission(change: models.PermissionChange) -> Outcome:
    from .. import shields
    payload: dict[str, Any] = {"permission": change.capability, "mode": change.mode}
    if change.agents:
        payload["agents"] = list(change.agents)
    if change.project:
        payload["project"] = change.project
    if change.ports:
        payload["ports"] = list(change.ports)   # the shield's section validator bounds them (local-ports only)

    def apply() -> tuple[models.Permission, ...]:
        shields.set_permission(payload)
        return tuple(models.Permission(capability=change.capability, mode=change.mode, agent=agent,
                                       project=change.project) for agent in (change.agents or (None,)))
    return through_approvals(judged_as("permissions.set"), payload, apply)


def _ask(row: shields.front.OpenAsk, state: str = "waiting", *, owner: bool = True) -> models.Ask:
    """*row* as the public ask. WHY *owner*: the old ``permission-requests`` read is the owner's (it needs the session
    token), so its ``name``, ``cost``, ``agent_name``, ``project`` and ``text`` are left "" for an agent reading or
    opening its own ask. ``detail`` is the same sentence as ``text`` (what the person reads before answering), so it
    is the owner's alone too: one dict holds every owner-only field, so no field can carry one to an agent."""
    mine = {"name": row.name, "cost": row.cost, "agent_name": row.agent_name, "project": row.project,
            "text": row.text, "detail": row.text} if owner else {}
    return models.Ask(id=row.id, agent=row.agent, capability=row.permission, what=row.claim or row.what, state=state,
                      asked_at=row.created, project_choice=row.project_choice,
                      default=_OFFERED.get(row.default, ""),
                      answers=tuple(models.AskChoice(choice=_OFFERED[choice], label=label)
                                    for choice, label in row.answers if choice in _OFFERED), **mine)


def _open_rows() -> tuple[shields.front.OpenAsk, ...]:
    from .. import shields
    return shields.front.open_asks()


def asks(agent: Optional[str] = None, instance: str = "") -> tuple[models.Ask, ...]:
    """The open asks; an *agent*: only its own INSTANCE's (security review U1), none when its instance can not be told."""
    return tuple(_ask(row, owner=agent is None) for row in _open_rows()
                 if agent is None or (bool(instance) and row.agent == agent and row.instance == instance))


def ask(request: models.AskRequest, *, agent: str, pid: int, instance: str = "", folder: str = "") -> models.Ask:
    """Open *agent*'s ask (its process *pid*, its *instance* and the *folder* it was started in named from the
    connection, never from the request; the folder is the project the person reads). Raises :class:`NotAsked` when
    the capability is not on "ask" for it."""
    from .. import shields
    row = shields.request_permission(request.capability, agent=agent, what=request.what, pid=pid, instance=instance,
                                     folder=folder)
    if row is None:
        raise NotAsked(request.capability)
    return _ask(row, owner=False)


def answer_ask(ask_id: str, answer: models.AskAnswer) -> Optional[Outcome]:
    """The person's *answer* to ask *ask_id*; None when no such ask is open."""
    from .. import shields
    row = next((each for each in _open_rows() if each.id == ask_id), None)
    if row is None:
        return None
    payload = {"id": ask_id, "choice": CHOICES[answer.answer]}
    if answer.project and answer.answer in PROJECT_SCOPED:
        payload["project"] = True   # kept to the ask's own project (the shield reads the project from the ask)

    def apply() -> models.Ask:
        shields.answer_permission(payload)
        return _ask(row, "denied" if answer.answer == "deny" else "allowed")
    return through_approvals(judged_as("permissions.answer"), payload, apply)


def held_back() -> tuple[models.AskHeldBack, ...]:
    """The permissions Blackbox stopped asking an agent instance about after several denials (the owner's)."""
    from .. import shields
    return tuple(models.AskHeldBack(agent=row.agent, instance=row.instance, capability=row.permission, asked=row.asked,
                                    until=row.until, text=row.text) for row in shields.held_back_asks())


def approvals_waiting() -> tuple[models.Approval, ...]:
    from .. import approvals
    return tuple(approval_record(held) for held in approvals.GATE.waiting())


def approval(approval_id: str) -> Optional[models.Approval]:
    """One held change: waiting or approved while it is held; denied when the person refused it; expired otherwise
    (it expired, or was used — the store keeps no record of an id it never held, so that reads expired too). None
    for an empty id."""
    from .. import approvals
    held = approvals.GATE.get(approval_id)
    if held is not None:
        return approval_record(held)
    if approvals.GATE.denied(approval_id):
        return models.Approval(id=approval_id, state="denied")
    return models.Approval(id=approval_id, state="expired") if approval_id else None


class NotConfirmable(Exception):
    """The held change can not be confirmed from the terminal now (the words say why: ``approvals.NotConfirmable``'s)."""


def challenge(approval_id: str) -> models.ApprovalChallenge:
    """``blackbox approve``'s first step for *approval_id* (``approvals.GATE.challenge``: claims its one prompt).
    Raises :class:`NotConfirmable` when two apps contest a pairing, or there is nothing to confirm."""
    from .. import approvals
    try:
        step = approvals.GATE.challenge(approval_id)
    except approvals.NotConfirmable as refused:
        raise NotConfirmable(str(refused)) from refused
    return models.ApprovalChallenge(nonce=step.nonce, folder=step.folder)


def answer_approval(approval_id: str, answer: models.ApprovalAnswer,
                    caller: approvals.Caller) -> Optional[models.Approval]:
    """A companion app's signed answer to *approval_id* (``approvals.GATE.answer``) from *caller*, its process as the
    pairing route checks it (an ``approvals.Caller``): the change as it now stands — approved, or denied — or None
    when the answer was refused (no such waiting change, a proof that does not fit the paired key, or a process that
    is not the pinned companion app, which is recorded HIGH)."""
    from .. import approvals
    if not approvals.GATE.answer(approval_id, answer.approve, answer.proof, caller):
        return None
    return approval(approval_id)


def pairing() -> models.Pairing:
    """Whether a companion app's key is paired, and where the person can confirm (``approvals.GATE.pairing``)."""
    from .. import approvals
    status = approvals.GATE.pairing()
    return models.Pairing(paired=status.paired, confirm_here=status.confirm_here,
                          confirm_in_terminal=status.confirm_in_terminal)


def pair(request: models.PairingRequest, caller: approvals.Caller) -> Optional[Outcome]:
    """Pair a companion app's key from *caller* (its process as the pairing route checks it) through the one pairing
    decision the old companion route uses too (``approvals.GATE.pair``): an Outcome whose value is the
    :class:`models.Pairing` once paired, or whose ``approval`` is the pairing held for the person; None when refused
    (not a key, a proof that does not fit, or a caller that is no program at all)."""
    from .. import approvals
    paired, held = approvals.GATE.pair(request.key, request.proof, caller)
    if paired:
        return Outcome(value=pairing())
    return Outcome(approval=approval_record(held)) if held is not None else None


def confirm(approval_id: str) -> Optional[models.Approval]:
    """Its second step: the change approved only when root wrote the challenge (``approvals.GATE.confirm``); None
    when not."""
    from .. import approvals
    return approval(approval_id) if approvals.GATE.confirm(approval_id) else None


__all__ = [
    "CHOICES",
    "PROJECT_SCOPED",
    "NotAsked",
    "NotConfirmable",
    "answer_approval",
    "answer_ask",
    "approval",
    "approvals_waiting",
    "ask",
    "asks",
    "challenge",
    "confirm",
    "held_back",
    "pair",
    "pairing",
    "permissions",
    "set_permission",
]
