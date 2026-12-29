"""The File Shield page and the permissions card on the engine's front (A2, §19): File Shield's reads as public
records, and each of its writes through the approval gate. Moved out of ``engine/facade.py`` by the size alarm as
:class:`FilePage`, which :class:`~.facade.Engine` builds on, so every method is still ``engine.<name>(...)``.

Usage::

    engine.protected_items(); engine.protect_item(path)          # -> Outcome (a protection added at once)
    engine.permission_catalogue(agent="claude-code")             # -> models.PermissionCatalogue
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..kernel.query_values import page_offset
from . import instances, models, readings
from .changes import Outcome, judged_as, through_approvals

if TYPE_CHECKING:
    from .facade import Page

class FilePage:
    """The File Shield page's and the permissions card's methods of the engine's front."""

    # -- the File Shield page (A2, §19): File Shield's front, each change through the approval gate ------------------

    def protected_items(self) -> tuple[models.ProtectedItem, ...]:
        """The person's protected items, then the built-in ones."""
        from .. import shields
        return tuple(readings.protected_record(item) for item in shields.protected_items())

    def file_refusals(self, limit: int = 50) -> tuple[models.FileRefusal, ...]:
        """The newest refusals of protected items (at most 200), each with the agent instance it belongs to."""
        from .. import shields
        return tuple(readings.refusal_record(row) for row in shields.file_refusals(limit=limit, owner_of=instances.finding_owners))

    def file_changes(self, cursor: str = "") -> Page[models.FileChange]:
        """The helper's real-time changes after *cursor* (a change's ``cursor``; "" from the start). The page's
        ``next_cursor`` is always where to read on, also when nothing changed. Raises
        ``kernel.query_values.BadQueryValue`` for a cursor that is not ASCII digits."""
        from .. import shields
        since = page_offset(cursor)
        from .facade import Page   # defined beside the front, which builds on this class
        seq, found = shields.file_changes(since=since)
        return Page(items=tuple(readings.change_record(change) for change in found), next_cursor=str(seq))

    def sandbox(self) -> models.SandboxStatus:
        """The OS sandbox (its profile and launchers brought in step, as the page's read always did)."""
        from .. import shields
        return readings.sandbox_record(shields.sandbox_view())

    def protect_item(self, path: str) -> Outcome:
        """Protect *path* now (stricter, never held); the outcome's value is the protected list."""
        def apply() -> tuple[models.ProtectedItem, ...]:
            from .. import shields
            shields.protect_item(path)
            return self.protected_items()
        return through_approvals(judged_as("shields.files.protect"), {"path": path}, apply)

    def unprotect_item(self, path: str) -> Outcome:
        """Stop protecting *path*: it turns protection down, so it waits for the person (held, 428)."""
        def apply() -> tuple[models.ProtectedItem, ...]:
            from .. import shields
            shields.unprotect_item(path)
            return self.protected_items()
        return through_approvals(judged_as("shields.files.unprotect"), {"path": path}, apply)

    def open_in_sandbox(self, app: str) -> Outcome:
        """Relaunch GUI editor *app* inside the sandbox (stricter, never held)."""
        def apply() -> models.SandboxOpened:
            from .. import shields
            return models.SandboxOpened(message=shields.open_in_sandbox(app))
        return through_approvals(judged_as("shields.files.open"), {"app": app}, apply)

    # -- the permissions card (A2 F2, §19; DEC-302): one view, its writes through the approval gate ------------------

    def permission_catalogue(self, agent: str = "", project: str = "") -> models.PermissionCatalogue:
        """The permissions card for every agent and folder, or for one agent and/or one project (File Shield refuses an
        unknown agent or a too-broad folder with its own words: ``shields.ShieldApiError``)."""
        from .. import shields
        return readings.catalogue_record(shields.card_view(agent=agent, project=project, runs=instances.sandboxed_runs))

    def permission_clear(self, change: models.PermissionClear) -> Outcome:
        """Remove one rule (a loosening when it blocked or asked: held). Answers the card for every agent."""
        body = {"row": change.row} if change.row else _given(permission=change.permission, agent=change.agent,
                                                              project=change.project, target=change.target)
        return self._card_change("permissions.clear", body)

    def folder_set(self, change: models.FolderSet) -> Outcome:
        """Keep a folder from agents in one scope: File Shield's ``folder-set``, judged as its route is (a widening,
        none -> read, is held). Answers the card for every agent."""
        body = {"path": change.path, "access": change.access, **_given(agent=change.agent, project=change.project)}
        return self._card_change("permissions.folders_set", body)

    def folder_clear(self, change: models.FolderClear) -> Outcome:
        body = {"row": change.row} if change.row else _given(path=change.path, agent=change.agent, project=change.project)
        return self._card_change("permissions.folders_clear", body)

    def open_place_accept(self, change: models.OpenPlaceChange) -> Outcome:
        """Accept a place this machine could not close as open (a loosening: held)."""
        return self._card_change("permissions.open_place_accept", {"path": change.path})

    def open_place_clear(self, change: models.OpenPlaceChange) -> Outcome:
        return self._card_change("permissions.open_place_clear", {"row": change.row} if change.row else {"path": change.path})

    def stop_for_restart(self, change: models.AgentStop) -> Outcome:
        """Stop a running agent that still has its old permissions, so it restarts with the new ones (held: the person
        confirms it)."""
        return self._card_change("permissions.stop_for_restart", {"instance": change.instance})

    def _card_change(self, operation: str, body: dict) -> Outcome:
        """v1 *operation*'s card write with *body*: File Shield's write the operation's row is judged as."""
        from .. import approvals
        route = judged_as(operation)
        _shield, name = approvals.shield_write(route) or ("", "")

        def apply() -> models.PermissionCatalogue:
            from .. import shields
            shields.card_write(name, body, runs=instances.sandboxed_runs)
            return self.permission_catalogue()
        return through_approvals(route, body, apply)


def _given(**fields: str) -> dict:
    """Only the fields a request gave: the shield reads a missing scope as "every one", never an empty name."""
    return {name: value for name, value in fields.items() if value}


__all__ = ["FilePage"]
