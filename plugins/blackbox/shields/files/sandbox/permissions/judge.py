"""Which change of the sandbox permissions turns protection DOWN — and so waits for the person.

A change loosens when, at any scope either side names (and everywhere), a permission's effective
mode moves up (block → ask → allow) — for the permission as a whole or for any one target (a host, an
item) either side names, local-ports gains a reachable port, a folder rule is
removed or widened (none → read), or a place is accepted open. Clearing a "block" rule is a loosening when the mode it falls
back to is higher. When the current setting can not be read at all, any change of it is held. The reasons are built here from the catalogue, never from the caller's
words.

Registered as ``approvals.SECTION_JUDGES["agent_sandbox"]`` (so ``/api/settings`` can not go
round it) and used by the permission endpoints' weakening judges.

Usage::

    loosened(before, after)   # ["Let Claude Code in ~/work/shop use Docker (without asking; was: ask)"]
"""

from __future__ import annotations

from typing import Any, Optional

from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import Worded, named
from .catalogue import PERMISSIONS, THIS_MACHINE
from .model import Access, Mode, Scope, Settings
from .section import REMOVE, in_force, stored, unread, validate_section, with_legacy

#: Said for any change while the current setting can not be read.
UNREADABLE = "Change the agent sandbox's permissions (the current setting could not be read, so Blackbox asks)"


def _points(*settings: Settings) -> list[Scope]:
    """Every scope the settings name, and everywhere."""
    scopes = [Scope()] + [rule.scope for each in settings for rule in each.rules] \
        + [folder.scope for each in settings for folder in each.folders]
    return list(dict.fromkeys(scopes))


def _who(scope: Scope) -> str:
    """Who *scope* means, for the question: a project of any length by its start, end and length."""
    return Scope(agent=scope.agent).words(product_name) + (f" in {named(scope.project)}" if scope.project else "")


def _folder_of(scope: Scope) -> str:
    return scope.project_path() or "/"


def _loosened_at(before: Settings, after: Settings, permission: Any, scope: Scope, target: str,
                 everywhere: dict[tuple[str, str], tuple[Mode, Mode]], own: set[tuple[str, Scope, str]]) -> Optional[Worded]:
    """Why *permission* (for *target*, "" = as a whole) loosens for *scope*, or None. What already changes for every
    agent is not said again per project, unless a rule of its own goes or loosens there."""
    folder = _folder_of(scope)
    was, now = before.mode(permission, scope.agent, folder, target), after.mode(permission, scope.agent, folder, target)
    if scope == Scope():
        everywhere[(permission.id, target)] = (was, now)
    if now.rank <= was.rank or not (scope == Scope() or (permission.id, scope, target) in own
                                    or everywhere.get((permission.id, target)) != (was, now)):
        return None
    what = permission.name + (f" for {named(target)}" if target else "")
    return Worded(f"Let {_who(scope)} use {what} ({'ask you each time' if now is Mode.ASK else 'without asking'}; "
                  f"was: {was.value})" + (f": {permission.cost}" if permission.cost_told else ""), [scope.project, target])


def loosened(before: Optional[Settings], after: Settings) -> list[str]:
    """Why going from *before* to *after* turns protection down (``[]`` when it does not)."""
    if before is None:
        return [UNREADABLE]
    reasons: list[str] = []
    # What already changes for every agent is not said again per project, unless a rule of its own goes or loosens there.
    # A permission that takes targets is judged for the permission as a whole AND for every target either side names:
    # a rule for one host changes nothing else, so only that host's own comparison can show its loosening.
    everywhere: dict[tuple[str, str], tuple[Mode, Mode]] = {}
    own = {rule.identity for rule in before.rules}
    targets = {permission.id: ("", *dict.fromkeys((*before.targets(permission.id), *after.targets(permission.id))))
               for permission in PERMISSIONS}
    for scope in _points(before, after):
        folder = _folder_of(scope)
        for permission in PERMISSIONS:
            for target in targets[permission.id]:
                reason = _loosened_at(before, after, permission, scope, target, everywhere, own)
                if reason:
                    reasons.append(reason)
            if permission.ports:
                # BB-340: a newly-listed reachable port loosens WHATEVER the mode — not only while blocked. local-ports
                # starts on ALLOW, and while the agent's internet is limited (the macOS default) it reaches only the
                # ports listed, so listing one opens that service to agents and must wait for the person.
                added = set(after.ports(permission.id, scope.agent, folder)) - set(before.ports(permission.id, scope.agent, folder))
                if added:
                    reasons.append(Worded(f"Let {_who(scope)} reach port{'s' if len(added) > 1 else ''} "
                                          f"{', '.join(map(str, sorted(added)))} on {THIS_MACHINE}", [scope.project]))
    kept = {(each.path, each.scope): each.access for each in after.folders}
    for each in before.folders:
        access = kept.get((each.path, each.scope))
        if access is None:
            reasons.append(Worded(f"Stop keeping {named(each.path)} from {_who(each.scope)}", [each.path, each.scope.project]))
        elif each.access is Access.NONE and access is Access.READ:
            reasons.append(Worded(f"Let {_who(each.scope)} read {named(each.path)}", [each.path, each.scope.project]))
    reasons += [Worded(f"Let agents start although {named(place)} can not be closed to them on {THIS_MACHINE}", [place])
                for place in after.open_places if place not in before.open_places]
    return list({getattr(reason, "whole", reason): reason for reason in reasons}.values())


def section_weakening(raw: Any) -> list[str]:
    """Why writing *raw* as the ``agent_sandbox`` section turns protection down (``[]`` when it does
    not, or when the writer will refuse it anyway): judged on the section the writer would write. Only
    the rows that can be read are compared; taking one out that can not be read always asks, and a
    question says how many more there are."""
    errors: list[str] = []
    section, before = validate_section(raw, errors), stored()
    if errors:
        return []
    if before is None:
        return [UNREADABLE]
    rows, asked = unread(), raw.get(REMOVE)
    out = [row for row in rows if isinstance(asked, list) and row.id in asked]
    reasons = loosened(before, with_legacy(in_force(section)))
    reasons += [Worded(f"Remove a stored sandbox rule that can not be read now ({row.text})", [row.id]) for row in out]
    left = len(rows) - len(out)
    if reasons and left:
        reasons.append(f"{left} other stored sandbox rule{'' if left == 1 else 's'} can not be read now and {'stays' if left == 1 else 'stay'} as stored")
    return reasons


__all__ = ["UNREADABLE", "loosened", "section_weakening"]
