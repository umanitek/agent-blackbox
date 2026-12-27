"""File Shield's front for the engine (engine SDK A2): the page's own reads and writes as typed entries — what the
engine's v1 ``shields.files.*`` serve. No route changes: each entry is exactly the File Shield endpoint the dashboard
calls (``call_api`` with a quiet context), and its answer read into a record here, where the endpoint's shape lives.

Usage::

    shields.protected_items()                      # the person's protected items, then the built-in ones
    shields.file_refusals(limit=50, owner_of=resolve)   # the newest refusals, each with its agent instance
    shields.file_changes(since=0)                  # (seq, changes) — the helper's real-time changes after *since*
    shields.sandbox_view()                         # the OS sandbox (and its profile and launchers brought in step)
    shields.protect_item("~/Documents/Taxes"); shields.unprotect_item(...); shields.open_in_sandbox("cursor")

The writes apply AS GIVEN: a caller passes each through ``approvals.decide`` first (the engine's
``through_approvals``), so ``unprotect`` — which turns protection down — waits for the person. A refusal is the
shield's own :class:`~..shield_api.ShieldApiError`, its words kept.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Callable, Optional

from ..front import FILES, call_api, quiet_context
from ..shield_api import InstanceRef, RunningAgent
from . import status
from .changes import FileChange

#: ``owner_of(row) -> InstanceRef | None`` — the agent instance a refusal's row belongs to (KI-588).
OwnerOf = Callable[[Any], Optional[InstanceRef]]



@dataclass(frozen=True)
class ProtectedItem:
    """One protected item: as the person wrote it (*item*), a ``file``, ``folder`` or ``pattern``, whether it
    exists, its refusals so far; *built_in* when Blackbox protects it from install (not removable here); whether it is
    *enforced* (refused, not only flagged, in Audit mode) and the words it is enforced by (*enforcement*)."""

    item: str
    kind: str
    exists: bool
    hits: int = 0
    built_in: bool = False
    enforced: bool = False
    enforcement: str = ""


@dataclass(frozen=True)
class FileRefusal:
    """One refusal: when, its kind, the protected *item* and the *path* asked for, the *route* (how it was reached),
    the agent, tool and decision, and the agent instance and sub-agent it belongs to ("" when unknown)."""

    ts: float
    kind: str
    item: str
    path: str
    route: str
    agent: str
    tool: str
    decision: str
    instance: str = ""
    sub_agent: str = ""


@dataclass(frozen=True)
class SandboxLayer:
    """One enforcement layer (Linux has several; macOS's Seatbelt is one, shown as none): enforced yes/no, why."""

    layer: str
    enforced: str
    note: str = ""


@dataclass(frozen=True)
class SandboxLaunch:
    """One way of starting an agent: whether the sandbox's launchers reach it, and how (or why not)."""

    launch: str
    covered: bool
    how: str = ""


@dataclass(frozen=True)
class SandboxAgent:
    """One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and the
    protection it gets (``sandboxed``, ``shells`` or ``hooks``) with the note that says why."""

    id: str
    name: str
    commands: tuple[str, ...]
    sandboxed: bool
    launcher: bool
    protection: str
    protection_note: str = ""
    protection_label: str = ""


@dataclass(frozen=True)
class SandboxApp:
    """One GUI editor Blackbox can open inside the sandbox, and whether it is installed."""

    id: str
    name: str
    installed: bool
    note: str = ""


@dataclass(frozen=True)
class SandboxView:
    """The OS sandbox as the page shows it; *unavailable* says why it can not run here ("" when it can)."""

    unavailable: str = ""
    layers: tuple[SandboxLayer, ...] = ()
    profile: str = ""
    on_path: bool = False
    restart_note: str = ""
    agents: tuple[SandboxAgent, ...] = ()
    coverage: tuple[SandboxLaunch, ...] = ()
    apps: tuple[SandboxApp, ...] = ()


def _get(name: str, params: dict[str, str], context: Any = None) -> dict[str, Any]:
    return call_api(FILES, "GET", name, context or quiet_context(), params) or {}


def protected_items() -> tuple[ProtectedItem, ...]:
    """The person's protected items, then the built-in ones (File Shield's ``protected`` read). WHY ``enforced`` and
    the words are worked out here from ``built_in`` and the shield's switch: the old read keeps its shape (a built-in
    row's ``enforced`` is its words) for an installed companion app the engine does not update; v1 gives the bool and
    the words apart. A person's own item is refused inside Blackbox's guard, which the switch turns off, so while File
    Shield is OFF it is not protected and reads ``enforced`` false with :data:`.status.OWN_OFF` — the state the guard
    is really in, never read back from the saved list (BB-410, LES-166). The built-in items are enforced from install
    whatever the switch says, so they are left exactly as they are."""
    answer = _get("protected", {})
    on = bool(answer.get("enabled"))
    own = (True, status.OWN_ENFORCED) if on else (False, status.OWN_OFF)
    items = []
    for row in answer.get("items") or ():
        built_in = bool(row.get("built_in"))
        enforced, enforcement = (False, status.DEFAULTS_ENFORCED) if built_in else own
        items.append(ProtectedItem(item=str(row["item"]), kind=str(row["kind"]), exists=bool(row.get("exists")),
                                   hits=int(row.get("hits") or 0), built_in=built_in,
                                   enforced=enforced, enforcement=enforcement))
    return tuple(items)


def file_refusals(limit: int = 50, owner_of: Optional[Callable[[], OwnerOf]] = None) -> tuple[FileRefusal, ...]:
    """The newest refusals (at most the shield's 200); *owner_of* builds the instance resolver once per listing."""
    context = replace(quiet_context(), finding_owners=owner_of) if owner_of is not None else None
    return tuple(FileRefusal(ts=float(row["ts"]), kind=str(row["kind"]), item=str(row["item"]), path=str(row["path"]),
                             route=str(row["route"]), agent=str(row["agent"]), tool=str(row["tool"]),
                             decision=str(row["decision"]), instance=str(row.get("instance") or ""),
                             sub_agent=str(row.get("sub_agent") or ""))
                 for row in _get("hits", {"limit": str(max(1, limit))}, context).get("hits") or ())


def file_changes(since: int = 0) -> tuple[int, tuple[FileChange, ...]]:
    """``(seq, changes)``: the helper's real-time changes after *since*; *seq* is where the next read starts."""
    answer = _get("changes", {"since": str(max(0, since))})
    return int(answer.get("seq") or 0), tuple(FileChange(**row) for row in answer.get("changes") or ())


def sandbox_view() -> SandboxView:
    """The OS sandbox. WHY the read keeps File Shield's sync: the endpoint brings the sandbox profile and launchers in
    step with the setting as it reads, and that is what heals a hand-edited setting or an upgraded profile — a read
    that skipped it would report protection the sandbox does not have yet (LES-166)."""
    view = _get("sandbox", {})
    return SandboxView(
        unavailable=str(view.get("unavailable") or ""),
        layers=tuple(SandboxLayer(str(row["layer"]), str(row["enforced"]), str(row.get("note") or ""))
                     for row in view.get("layers") or ()),
        profile=str(view.get("profile") or ""), on_path=bool(view.get("on_path")),
        restart_note=str(view.get("restart_note") or ""),
        agents=tuple(SandboxAgent(id=str(row["id"]), name=str(row["name"]), commands=tuple(map(str, row["commands"])),
                                  sandboxed=bool(row["sandboxed"]), launcher=bool(row["launcher"]),
                                  protection=str(row["protection"]), protection_note=str(row.get("protection_note") or ""),
                                  protection_label=str(row.get("protection_label") or ""))
                     for row in view.get("agents") or ()),
        coverage=tuple(SandboxLaunch(str(row["launch"]), bool(row["covered"]), str(row.get("how") or ""))
                       for row in view.get("coverage") or ()),
        apps=tuple(SandboxApp(str(row["id"]), str(row["name"]), bool(row["installed"]), str(row.get("note") or ""))
                   for row in view.get("apps") or ()))


def _post(name: str, body: dict[str, Any]) -> Any:
    return call_api(FILES, "POST", name, quiet_context(), body)


def protect_item(path: str) -> None:
    """Add *path* to the protected list at once (stricter: never held)."""
    _post("protect", {"path": path})


def unprotect_item(path: str) -> None:
    """Take *path* off the list AS GIVEN — a caller holds it first (it turns protection down)."""
    _post("unprotect", {"path": path})


@dataclass(frozen=True)
class HeldBackAsk:
    """A permission Blackbox stopped asking an agent instance about after several denials: *asked* times, refused
    until *until*, and the shield's one line for the person (*text*)."""

    agent: str
    instance: str
    permission: str
    asked: int
    until: float
    text: str


def held_back_asks() -> tuple[HeldBackAsk, ...]:
    """The permission card's held-back lines (File Shield's ``permission-requests`` read, ``held_back``)."""
    return tuple(HeldBackAsk(agent=str(row.get("agent") or ""), instance=str(row.get("instance") or ""),
                             permission=str(row["permission"]), asked=int(row.get("asked") or 0),
                             until=float(row.get("until") or 0), text=str(row.get("text") or ""))
                 for row in _get("permission-requests", {}).get("held_back") or ())


#: The permission card's writes beyond setting a permission (File Shield's own endpoints; each answers the view).
CARD_WRITES = frozenset({"permission-clear", "folder-set", "folder-clear", "open-place-accept", "open-place-clear", "stop-agent"})
#: ``runs() -> [RunningAgent]`` — the live agents inside the sandbox, as the agent tracker sees them.
Runs = Callable[[], list[RunningAgent]]


def _with_runs(runs: Optional[Runs]) -> Any:
    """A quiet context that knows the sandboxed runs: WHY — the card's ``restart_needed`` and ``stop-agent`` read them,
    and without them the card would list no agent waiting for a restart and could stop none."""
    return replace(quiet_context(), sandboxed_runs=runs)


def card_view(agent: str = "", project: str = "", runs: Optional[Runs] = None) -> Any:
    """File Shield's ``permissions`` view for the card — every agent and folder, or one agent and/or one project —
    with ``restart_needed`` from *runs*. Raises the shield's ShieldApiError for an unknown agent or a too-broad folder."""
    query = {name: value for name, value in (("agent", agent), ("project", project)) if value}
    return call_api(FILES, "GET", "permissions", _with_runs(runs), query) or {}


def card_write(name: str, body: dict[str, Any], runs: Optional[Runs] = None) -> None:
    """One of the permission card's writes (:data:`CARD_WRITES`) AS GIVEN — a caller holds a loosening first."""
    if name not in CARD_WRITES:
        raise ValueError(f"not a permission card write: {name}")
    call_api(FILES, "POST", name, _with_runs(runs), body)


def open_in_sandbox(app: str) -> str:
    """Relaunch GUI editor *app* (``cursor`` | ``windsurf``) inside the sandbox; the shield's sentence about it."""
    return str((_post("open-protected", {"app": app}) or {}).get("message") or "")


__all__ = [
    "CARD_WRITES",
    "FileRefusal",
    "OwnerOf",
    "ProtectedItem",
    "Runs",
    "SandboxAgent",
    "SandboxApp",
    "SandboxLaunch",
    "SandboxLayer",
    "SandboxView",
    "card_view",
    "card_write",
    "file_changes",
    "file_refusals",
    "open_in_sandbox",
    "protect_item",
    "protected_items",
    "sandbox_view",
    "unprotect_item",
]
