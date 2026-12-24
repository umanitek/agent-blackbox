"""The owner's permissions namespace of a client (``bb.permissions``): every agent's permissions, the asks' answers and
the permissions card (what it draws and the changes it makes), split out of ``namespaces`` by the size alarm. An
agent's own permissions and asks (``AgentPermissions``, which this extends) stay there.

Usage::

    change = bb.permissions.set("network", "block", agents=("claude-code",))   # tightening: applied at once
    card = bb.permissions.catalogue(agent="claude-code")                       # what the card draws
    bb.permissions.set_folder("~/Secrets", "none", agent="codex")              # a new rule: applied at once
    change = bb.permissions.answer(ask.id, "agent")                            # an allow: waits for the person
    if not change.applied:
        change = change.wait(timeout=120)

Every call is the owner's. A loosening comes back as a held :class:`~blackbox.pages.Change`, never as an error.
"""

from __future__ import annotations

from typing import Optional

from .. import models
from ..namespaces import AgentPermissions, _op
from ..pages import Change, Page


class Permissions(AgentPermissions):
    """Every agent's permissions: tightening applies at once, loosening waits for the person."""

    def set(self, capability: str, mode: str, *, agents: tuple[str, ...] = (),
            project: Optional[str] = None, ports: tuple[int, ...] = ()) -> Change[Page[models.Permission]]:
        """*ports*: the ports a ``local-ports`` permission opens (none: every one it covers)."""
        body: dict = {"capability": capability, "mode": mode, "agents": list(agents), "project": project}
        if ports:
            body["ports"] = list(ports)
        return self._change(_op("permissions.set"), body, models.Permission, many=True)

    def answer(self, ask_id: str, answer: str, *, project: bool = False) -> Change[models.Ask]:
        """Answer an agent's ask with one of its ``answers``: ``once``, ``agent`` (this agent type), ``all`` (every
        agent) or ``deny`` (``always`` still answers, as an older client's). *project*: keep an ``agent`` or ``all``
        allow to the ask's ``project_choice``. Every allow waits for the person; deny applies at once."""
        return self._change(_op("permissions.answer", ask_id), {"answer": answer, "project": project}, models.Ask)

    def held_back(self) -> Page[models.AskHeldBack]:
        """The permissions Blackbox stopped asking an agent about after several denials (one line each)."""
        return self._list(_op("permissions.held_back"), models.AskHeldBack)

    # -- the permissions card: everything it draws, and the changes it makes (each answers the card, or is held)

    def catalogue(self, *, agent: Optional[str] = None, project: Optional[str] = None) -> models.PermissionCatalogue:
        """Each permission explained where it is set, the exceptions, the agents waiting for a restart and the lists
        no setting relaxes — for every agent, or one agent and/or one project."""
        return self._get(_op("permissions.catalogue"), models.PermissionCatalogue, agent=agent, project=project)

    def clear(self, *, permission: str = "", agent: str = "", project: str = "", target: str = "",
              row: str = "") -> Change[models.PermissionCatalogue]:
        """Remove one rule (by its words, or an unreadable stored row by its ``row`` id); removing a block waits."""
        body = {"permission": permission, "agent": agent, "project": project, "target": target, "row": row}
        return self._change(_op("permissions.clear"), body, models.PermissionCatalogue)

    def set_folder(self, path: str, access: str, *, agent: str = "",
                   project: str = "") -> Change[models.PermissionCatalogue]:
        """Keep folder *path* from agents: *access* ``none`` (no read, no write) or ``read`` (read only), for one *agent*
        and/or one *project* ("" = every one). A new rule and a narrowing (read -> none) apply at once; a widening
        (none -> read) waits for the person."""
        body = {"path": path, "access": access, "agent": agent, "project": project}
        return self._change(_op("permissions.folders_set"), body, models.PermissionCatalogue)

    def clear_folder(self, *, path: str = "", agent: str = "", project: str = "",
                     row: str = "") -> Change[models.PermissionCatalogue]:
        body = {"path": path, "agent": agent, "project": project, "row": row}
        return self._change(_op("permissions.folders_clear"), body, models.PermissionCatalogue)

    def accept_open_place(self, *, path: str = "", row: str = "") -> Change[models.PermissionCatalogue]:
        """Accept a place this machine could not close to agents as open, by its *path* or an unreadable stored *row*
        (that waits for the person)."""
        return self._change(_op("permissions.open_place_accept"), {"path": path, "row": row},
                            models.PermissionCatalogue)

    def clear_open_place(self, *, path: str = "", row: str = "") -> Change[models.PermissionCatalogue]:
        return self._change(_op("permissions.open_place_clear"), {"path": path, "row": row},
                            models.PermissionCatalogue)

    def stop_for_restart(self, instance: str) -> Change[models.PermissionCatalogue]:
        """Stop a running agent that still has its old permissions, so it restarts with the new ones (the person
        confirms it)."""
        return self._change(_op("permissions.stop_for_restart"), {"instance": instance}, models.PermissionCatalogue)
