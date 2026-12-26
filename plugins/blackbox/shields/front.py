"""The shields' front for the engine: the File Shield permission and ask endpoints, Network Shield's SSH and freeze
views and its page's reads and writes (A4) as plain entries — what the engine's v1 ``permissions.*``,
``shields.network.*`` read and write (engine SDK I1). No route changes: each entry is exactly the shield endpoint the dashboard calls (``call_api``).

Usage::

    shields.permissions_view(agent="codex")                 # the File Shield "permissions" view
    shields.set_permission({"permission": "network", "mode": "block", "agents": ["codex"]})
    shields.permission_requests(); shields.answer_permission({"id": "r-1", "choice": "once"})
    shields.request_permission("network", agent="codex", what="fetch the docs", pid=4242)   # an agent's own ask
    shields.ssh_status(); shields.freeze_status()           # the SSH and freeze views
    shields.front.network_read("connections"); shields.front.network_write("unblock-address", {"ip": "203.0.113.9"})
    shields.front.enforcer_counts()                         # Network Shield's enforcer, typed (the v1 overview)

A change that can lower protection is judged by the same ``write_weakening`` the dashboard's approval gate reads;
the caller holds it (``approvals``). The context is a quiet one: none of these endpoints asks the assistant or
reads the network indicators.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

from .files.sandbox import permissions
from .json_records import JsonValue
from .network.mode import BUILT_IN_LISTS
from .shield_api import AssistantAnswer, ShieldContext

FILES, NETWORK = "file-shield", "network-shield"


def call_api(shield_id: str, method: str, name: str, context: ShieldContext, data: Any) -> JsonValue:
    """The package entry's ``call_api`` (the shield registry lives there), read at call time."""
    from .. import shields
    return shields.call_api(shield_id, method, name, context, data)


def _no_assistant(_message: str) -> AssistantAnswer:
    raise RuntimeError("the assistant is not part of the engine's v1 API")


def quiet_context(*, peer: Any = None, body: bytes = b"") -> ShieldContext:
    """A context for an endpoint that reads neither the assistant nor the network indicators."""
    return ShieldContext(network_indicators=lambda: None, ask_assistant=_no_assistant, peer=peer, request_body=body)


def permissions_view(agent: Optional[str] = None, project: Optional[str] = None) -> JsonValue:
    query = {name: value for name, value in (("agent", agent), ("project", project)) if value}
    return call_api(FILES, "GET", "permissions", quiet_context(), query)


def set_permission(body: Mapping[str, Any]) -> JsonValue:
    """Write a permission rule AS GIVEN: no approval check here. A caller passes the change through
    ``approvals.decide`` first (the engine's ``through_approvals``), so a loosening waits for the person; called
    directly it would apply one at once."""
    return call_api(FILES, "POST", "permission-set", quiet_context(), dict(body))


def permission_requests() -> JsonValue:
    return call_api(FILES, "GET", "permission-requests", quiet_context(), {})


@dataclass(frozen=True)
class PermissionMode:
    """One permission's mode in File Shield's permissions view (``block`` | ``ask`` | ``allow``)."""

    id: str
    mode: str


def _answers(listed: Any) -> tuple[tuple[str, str], ...]:
    """The ``(choice, label)`` pairs of an ask, read entry by entry: an entry that is not a mapping or names no choice is
    dropped alone, never the whole read (LES-PENDING-72c44c); answers that are not a list are none."""
    if not isinstance(listed, list):
        return ()
    return tuple((str(each["choice"]), str(each.get("label") or "")) for each in listed
                 if isinstance(each, Mapping) and each.get("choice"))


@dataclass(frozen=True)
class OpenAsk:
    """One open ask: an agent wanted *permission* (``what`` it was doing, the shield's ``text`` for the person), when
    it was ``created``, and the agent ``instance`` it came from ("" when it was not told). ``answers`` are the
    ``(choice, label)`` pairs the person is offered, ``default`` the one suggested, ``project_choice`` the project a
    lasting allow may be kept to ("" when none) — what the permission card shows (A2 F2b). The permission's ``name``
    and ``cost``, the asker's product name (``agent_name``) and the ``project`` it asked in, as the read words them."""

    id: str
    agent: str
    permission: str
    what: str = ""
    created: float = 0.0
    text: str = ""
    instance: str = ""
    answers: tuple[tuple[str, str], ...] = ()
    default: str = ""
    project_choice: str = ""
    name: str = ""
    cost: str = ""
    agent_name: str = ""
    project: str = ""
    #: The agent's own words for an ask it wrote (shown marked as its claim), "" for one Blackbox raised.
    claim: str = ""

    @classmethod
    def of(cls, row: Mapping[str, Any]) -> OpenAsk:
        return cls(id=str(row["id"]), agent=str(row.get("agent") or ""), permission=str(row["permission"]),
                   what=str(row.get("what") or ""), created=float(row.get("created") or 0), text=str(row.get("text") or ""),
                   instance=str(row.get("instance") or ""),
                   answers=_answers(row.get("answers")),
                   default=str(row.get("default") or ""), project_choice=str(row.get("project_choice") or ""),
                   name=str(row.get("name") or ""), cost=str(row.get("cost") or ""),
                   agent_name=str(row.get("agent_name") or ""), project=str(row.get("project") or ""),
                   claim=str(row.get("claim") or ""))


def permission_modes(agent: Optional[str] = None, project: Optional[str] = None) -> tuple[PermissionMode, ...]:
    """Each permission's mode for *agent* (in *project*), typed (engine SDK I1: permissions)."""
    view = permissions_view(agent=agent, project=project) or {}
    return tuple(PermissionMode(id=str(row["id"]), mode=str(row["mode"])) for row in view.get("permissions") or ())


def open_asks() -> tuple[OpenAsk, ...]:
    """The open asks, typed (engine SDK I1: permissions)."""
    return tuple(OpenAsk.of(row) for row in (permission_requests() or {}).get("requests") or ())


def answer_permission(body: Mapping[str, Any]) -> JsonValue:
    """Answer an agent's ask AS GIVEN: no approval check here. A caller passes the answer through ``approvals.decide``
    first (the engine's ``through_approvals``), so an "Allow" waits for the person; called directly it would apply."""
    return call_api(FILES, "POST", "permission-answer", quiet_context(), dict(body))


def request_permission(permission: str, *, agent: str, what: str, pid: int = 0, folder: str = "",
                       instance: str = "") -> Optional[OpenAsk]:
    """Open an agent's ask for *permission* (the person answers it) and answer it as the ``permission-requests`` read
    shows it — the one already open for this agent and permission when there is one. None when the permission is not
    on "ask" for that agent there (it is allowed, or blocked, and nobody is asked). *what* is the AGENT's text: it goes
    to the shield as the ask's claim, shown marked as the agent's own (review, security 9), never as Blackbox's words;
    *folder* is where the agent was started (the project the person reads)."""
    permissions.ask(permission, agent, instance, folder, "", pid, claim=what)
    open_now = [row for row in open_asks()
                if row.agent == agent and row.permission == permission and (not instance or row.instance == instance)]
    return open_now[-1] if open_now else None


def ssh_status() -> JsonValue:
    return call_api(NETWORK, "GET", "ssh-access", quiet_context(), {})


def freeze_status() -> JsonValue:
    return call_api(NETWORK, "GET", "freeze", quiet_context(), {})


@dataclass(frozen=True)
class EnforcerCounts:
    """Network Shield's enforcer as the overview counts it, typed (engine SDK I1): ``running`` only while the system
    protection helper is installed and its last report is fresh (``enforcer_status.summary``: measured from the
    report's age, never a saved flag, LES-166), and what it stopped since it last started — refused lookups
    (``blocked_total``) and firewall drops (``firewall_dropped``)."""

    running: bool = False
    blocked_total: int = 0
    firewall_dropped: int = 0


def enforcer_counts() -> EnforcerCounts:
    """The enforcer as Network Shield's own overview reads it (its ``enforcer`` value: ``enforcer_status.summary``)."""
    from .network.protect import enforcer_status
    view = enforcer_status.summary()
    return EnforcerCounts(running=view["running"] is True, blocked_total=int(view.get("blocked_total") or 0),
                          firewall_dropped=int(view.get("firewall_dropped") or 0))


#: The Network Shield page's own endpoints (engine SDK A4, §20): what the engine's v1 ``shields.network.*`` read and
#: write. Every other Network Shield endpoint (the helper's signed plans and reports, the companion app's) is not one.
NETWORK_READS = frozenset({"system", "connections", "ssh-access", "lists", "remote-access", "overview", "blocks",
                           "exposure", "posture", "address"})
NETWORK_WRITES = frozenset({"ssh-settings", "ssh-key-approve", "ssh-key-unapprove", "ssh-key-remove", "freeze",
                            "unfreeze", "list-accept-size", "remote-settings", "unblock-address", "end-session",
                            "block-address", "posture-fix", "posture-refresh", "tamper-guard"})


def network_read(name: str, params: Optional[Mapping[str, str]] = None) -> JsonValue:
    """One of the page's reads (:data:`NETWORK_READS`), with its query *params* (``blocks``' limit); Network Shield's
    own refusal (a 409 while it is off) raised."""
    if name not in NETWORK_READS:
        raise ValueError(f"not a Network Shield page read: {name}")
    return call_api(NETWORK, "GET", name, quiet_context(), dict(params or {}))


def network_write(name: str, body: Mapping[str, Any], *, peer: Any = None) -> JsonValue:
    """One of the page's writes (:data:`NETWORK_WRITES`), applied AS GIVEN: the caller passes it through the approval
    gate first (``approvals.decide`` reads Network Shield's own judge of what turns protection down). *peer*: the
    connection it was asked on (``ssh-settings`` tells the asker's own SSH session by it); None when not known."""
    if name not in NETWORK_WRITES:
        raise ValueError(f"not a Network Shield page write: {name}")
    return call_api(NETWORK, "POST", name, quiet_context(peer=peer), dict(body))


__all__ = ["BUILT_IN_LISTS", "NETWORK_READS", "NETWORK_WRITES", "EnforcerCounts", "OpenAsk", "PermissionMode",
           "answer_permission", "call_api", "enforcer_counts", "freeze_status", "network_read", "network_write",
           "open_asks", "permission_modes", "permission_requests", "permissions_view", "quiet_context",]
