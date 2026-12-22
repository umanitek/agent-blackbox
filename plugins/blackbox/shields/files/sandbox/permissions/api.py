"""The sandbox permissions' endpoints, merged into File Shield's (``/api/shields/file-shield/api/<name>``).

Reads (GET):

* ``permissions`` — the catalogue with each permission's mode everywhere and per sandboxed agent,
  each explained where it is edited (``unlocks`` when allowed, ``when_blocked`` while blocked,
  ``cost`` if relaxed, its strict ``default``, its ``route`` and when a change applies: ``applies``
  ``now`` / ``after restart`` and the sentence ``applies_line``), the self-protection rules no
  setting relaxes (``always_on``), the never-list, what can not be controlled (each name + why),
  the person's rules and folder rules, per agent whether only the hook-enforced part applies (F9),
  and every agent a rule may name (``scope_agents``). With ``scope`` ``{agent?, project?}`` each
  ``mode`` is the one in force for that agent and/or project, ``set_here`` when a rule for exactly
  that scope decides it.

Writes (POST), each through the ONE settings writer with the section's validator:

* ``permission-set`` ``{permission, mode, agent?, project?, ports?}`` — sets one rule;
* ``permission-clear`` ``{permission, agent?, project?}`` — removes one;
* ``folder-set`` ``{path, access, agent?, project?}`` / ``folder-clear`` ``{path, agent?, project?}``;
* either clear with ``{row}`` — takes out a stored row that can not be read now (``unread`` in the
  read lists them, with their id); it always waits for the person, named.
* ``open-place-accept`` ``{path}`` / ``open-place-clear`` ``{path}`` — a place agents may start with
  although this machine could not close it (Linux). The read names the accepted ones (``open_places``)
  and the ones lately not closed (``not_closed``, each with whether the agent was refused its start).

A write that loosens (:func:`weakening`) is held by the approval gate (428) until the person
approves it with the companion app's key or their password; the session token alone is not
enough. A project or folder is canonicalised here (``mode.canonical_item``), so the validator
sees its one spelling. Each change is written to the audit log (``permission_changed``).

Usage::

    API_WRITES["permission-set"](context, {"permission": "docker", "mode": "allow", "agent": "claude-code"})
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any, Callable, Mapping

from ..... import audit, detection
from .....kernel import agent_hosts
from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import show_hidden
from .....kernel.settings import write_settings
from ....shield_api import ShieldApiError, ShieldContext
from ... import mode as mode_module
from .catalogue import ALWAYS_ON, BY_ID, NEVER, NOT_CONTROLLABLE, PERMISSIONS
from .judge import section_weakening
from .model import Access, FolderRule, Mode, Never, Permission, Route, Rule, Scope, Settings, canonical_target
from .section import FOLDERS, OPEN_PLACES, REMOVE, RULES, SECTION, as_section, current, known_agent, problems, unread

logger = logging.getLogger(__name__)
#: The longest name the page shows (a path's own limit).
MAX_SHOWN = mode_module.MAX_ITEM_CHARS
#: The audit record of a sandbox place that was lost or could not be closed (``platform/linux/cover_events``),
#: and its results that a person can accept.
NOT_CLOSED_EVENT = "sandbox_cover_lost"
NOT_CLOSED = ("not-started", "left-open")
AUDIT_SCANNED, MAX_NOT_CLOSED = 500, 20
#: When a change reaches an agent, per route.
APPLIES = {Route.BROKER: "now", Route.PROFILE: "after restart", Route.HOOK: "now"}
#: When a change reaches an agent, per route, in the person's words (shown next to every control).
APPLIES_LINE = {
    Route.BROKER: "Applies at once: Blackbox does this for the agent and decides each time it is asked.",
    Route.PROFILE: "Applies when the agent starts again: its sandbox is fixed when it starts.",
    Route.HOOK: "Applies at once, to every agent's next tool call, sandboxed or not.",
}
#: Said once for every permission: turning one down waits for the person.
LOOSENING_NOTE = "Loosening a permission waits for your approval; tightening one applies without asking."
HOOKS_ONLY_NOTE = ("not in the sandbox: only folder rules and the places something starts from apply (through its hooks); "
                   "the other permissions need the sandbox")


def _scope(body: Mapping[str, Any]) -> Scope:
    agent = str(body.get("agent") or "")
    if agent and not known_agent(agent):
        raise ShieldApiError(400, f"unknown agent {agent!r}")
    raw = body.get("project")
    project = mode_module.canonical_item(raw) if raw else ""
    if raw and project is None:
        raise ShieldApiError(400, "Name the project as one folder under ~/ or / — not the whole disk or your whole home folder.")
    return Scope(agent=agent, project=project or "")


def _rule(body: Mapping[str, Any]) -> Rule:
    permission = BY_ID.get(str(body.get("permission") or ""))
    if permission is None:
        raise ShieldApiError(404, "no such permission")
    if not permission.controllable:
        raise ShieldApiError(400, f"{permission.name} is {permission.note}")
    mode = next((each for each in permission.modes if each.value == body.get("mode")), None)
    if mode is None:
        raise ShieldApiError(400, f"{permission.name} can be set to {', '.join(each.value for each in permission.modes)}")
    ports = body.get("ports") or ()
    target = body.get("target", "")
    if "target" in body and (not permission.targets or canonical_target(permission.targets, target) != target):
        raise ShieldApiError(400, f"name one {permission.targets} in its one spelling" if permission.targets
                             else f"{permission.name} takes no target")
    return Rule(permission.id, mode, _scope(body), tuple(ports) if isinstance(ports, list) else (), target)


def _folder(body: Mapping[str, Any], access_needed: bool = True) -> FolderRule:
    path = mode_module.canonical_item(body.get("path"))
    if path is None:
        raise ShieldApiError(400, "Name one folder, written from ~/ or / — not the whole disk or your whole home folder.")
    access = next((each for each in Access if each.value == body.get("access")), Access.NONE if not access_needed else None)
    if access is None:
        raise ShieldApiError(400, "access is none or read")
    return FolderRule(path, access, _scope(body))


#: The most agent types one write may name (every catalogued agent fits).
MAX_AGENTS = 32


def _each_agent(body: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """*body* once per agent it names: ``agents`` (a list: several chosen agent types, the founder's "some agents"),
    else its one ``agent`` ("" = every agent). Each is checked like a single agent."""
    agents = body.get("agents")
    if agents is None:
        return [body]
    if not isinstance(agents, list) or not agents or len(agents) > MAX_AGENTS or not all(isinstance(each, str) and each for each in agents):
        raise ShieldApiError(400, "agents is a list of agent ids")
    if body.get("agent"):
        raise ShieldApiError(400, "name agent or agents, not both")
    return [{**body, "agent": each} for each in dict.fromkeys(agents)]


def _with_rule(settings: Settings, rule: Rule) -> Settings:
    kept = tuple(each for each in settings.rules if each.identity != rule.identity)
    return replace(settings, rules=kept + (rule,))


def _without_rule(settings: Settings, rule: Rule) -> Settings:
    return replace(settings, rules=tuple(each for each in settings.rules if each.identity != rule.identity))


def _with_folder(settings: Settings, folder: FolderRule) -> Settings:
    kept = tuple(each for each in settings.folders if (each.path, each.scope) != (folder.path, folder.scope))
    return replace(settings, folders=kept + (folder,))


def _without_folder(settings: Settings, folder: FolderRule) -> Settings:
    return replace(settings, folders=tuple(each for each in settings.folders if (each.path, each.scope) != (folder.path, folder.scope)))


def _open_place(body: Mapping[str, Any]) -> str:
    path = mode_module.canonical_item(body.get("path"))
    if path is None:
        raise ShieldApiError(400, "Name one file or folder, written from ~/ or / — not the whole disk or your whole home folder.")
    return path


def not_closed() -> list[dict[str, Any]]:
    """The places the launcher lately could not close at an agent's start, newest first, one row each:
    ``{"path", "refused"}`` (*refused*: the agent was not started for it)."""
    found: dict[str, dict[str, Any]] = {}
    for row in audit.read_audit(limit=AUDIT_SCANNED):
        detail = row.get("detail") if row.get("event") == NOT_CLOSED_EVENT else None
        path = mode_module.canonical_item(detail.get("place")) if isinstance(detail, Mapping) and detail.get("result") in NOT_CLOSED else None
        if path:
            found.setdefault(path, {"path": path, "refused": detail.get("result") == "not-started"})
    return list(found.values())[:MAX_NOT_CLOSED]


def _planned(name: str, body: Mapping[str, Any]) -> Settings:
    """The settings write *name* with *body* would leave (raises ShieldApiError for a bad body)."""
    now = current()
    if name == "permission-set":
        for each in _each_agent(body):
            now = _with_rule(now, _rule(each))
        return now
    if name == "permission-clear":
        for each in _each_agent(body):
            now = _without_rule(now, _rule({**each, "mode": Mode.BLOCK.value}))
        return now
    if name == "folder-set":
        return _with_folder(now, _folder(body))
    if name == "open-place-accept":
        return replace(now, open_places=tuple(dict.fromkeys((*now.open_places, _open_place(body)))))
    if name == "open-place-clear":
        return replace(now, open_places=tuple(each for each in now.open_places if each != _open_place(body)))
    return _without_folder(now, _folder(body, access_needed=False))


def _unread_named(name: str, body: Mapping[str, Any]) -> list[str]:
    """The ids of the stored rows that can not be read now which a clear names: by ``row``, the id the
    ``permissions`` read gives, or by the very words they are stored with (nothing resolved)."""
    if name not in ("permission-clear", "folder-clear", "open-place-clear"):
        return []
    if name == "open-place-clear":   # a place is stored as its words alone
        rows = [row for row in unread() if row.key == OPEN_PLACES]
        named = [row.id for row in rows if row.id == body.get("row") or row.row == body.get("path")]
        if body.get("row") and not named:
            raise ShieldApiError(404, "no such stored place (it was removed, or it can be read again)")
        return named
    key, field = (RULES, "permission") if name == "permission-clear" else (FOLDERS, "path")
    rows = [row for row in unread() if row.key == key]
    if body.get("row"):
        found = [row.id for row in rows if row.id == body["row"]]
        if not found:
            raise ShieldApiError(404, "no such stored rule (it was removed, or it can be read again)")
        return found
    def words(row: Mapping[str, Any]) -> tuple[Any, ...]:
        return row.get(field), row.get("agent") or "", row.get("project") or "", row.get("target") or ""
    wanted = words(body)
    if any(words(row) == wanted for row in as_section(current())[key]):
        return []   # a rule in force is what these words mean
    return [row.id for row in rows if isinstance(row.row, Mapping) and words(row.row) == wanted]


def _section(name: str, body: Mapping[str, Any]) -> dict[str, Any]:
    """The section write *name* with *body* asks the settings writer to save (its judge reads the same)."""
    gone = _unread_named(name, body)
    return {**as_section(current()), REMOVE: gone} if gone else as_section(_planned(name, body))


def _write(name: str, body: Mapping[str, Any]) -> dict[str, Any]:
    loosens, section = bool(weakening(name)(body)), _section(name, body)
    result = write_settings({SECTION: section})
    if not result.get("ok"):
        raise ShieldApiError(400, "; ".join(result.get("errors") or ["the sandbox permissions could not be saved"]))
    _audit(name, body, loosens)
    return view()


def _audit(name: str, body: Mapping[str, Any], loosens: bool) -> None:
    try:
        audit.record_for(audit.SANDBOX_RECORDER, event="permission_changed",
                         detail={"change": name, "permission": str(body.get("permission") or ""), "path": str(body.get("path") or ""),
                                 "agent": str(body.get("agent") or ",".join(map(str, body.get("agents") or []))),
                                 "project": str(body.get("project") or ""),
                                 "mode": str(body.get("mode") or body.get("access") or ""),
                                 "loosened": loosens})
    except Exception:   # health: allow BLE001 -- the change is saved; a failed record is logged
        logger.warning("blackbox: a sandbox permission change was not recorded", exc_info=True)


def weakening(name: str) -> Callable[[Mapping[str, Any]], list[str]]:
    """The approval gate's judge for write *name*: why it turns protection down (``[]``: it does not)."""
    def judge(body: Mapping[str, Any]) -> list[str]:
        try:
            return section_weakening(_section(name, body))
        except ShieldApiError:
            return []   # refused by the endpoint itself: nothing to confirm
    return judge


def _mode_row(settings: Settings, agent: str) -> dict[str, str]:
    return {each.id: settings.mode(each, agent).value for each in PERMISSIONS if each.controllable}


def _permission_row(settings: Settings, each: Permission, scope: Scope) -> dict[str, Any]:
    """One permission as the read shows it, its ``mode`` the one in force for *scope*, and
    ``set_here`` True when a rule for exactly that scope decides it (so the page can offer to
    clear it and fall back to the wider setting)."""
    rule = settings.rule(each.id, scope.agent, scope.project_path())
    return {"id": each.id, "name": each.name, "unlocks": each.unlocks, "when_blocked": each.when_blocked, "cost": each.cost,
            "route": each.route.value, "default": each.default.value, "modes": [mode.value for mode in each.modes],
            "mode": settings.mode(each, scope.agent, scope.project_path()).value, "applies": APPLIES[each.route],
            "applies_line": APPLIES_LINE[each.route], "set_here": rule is not None and rule.scope == scope,
            "controllable": each.controllable, "note": each.note, "ports": each.ports}


def _listed(entries: tuple[Never, ...]) -> list[dict[str, str]]:
    return [{"id": each.id, "name": each.name, "why": each.why} for each in entries]


def _shown(row: dict[str, Any]) -> dict[str, Any]:
    """*row*, with ``shown`` beside a name that holds hidden characters: the name with their code, as in the question."""
    shown = {field: show_hidden(row[field], MAX_SHOWN) for field in ("path", "project") if field in row}
    return {**row, "shown": shown} if any(shown[field] != row[field] for field in shown) else row


def view(sandboxed: tuple[str, ...] = (), scoped: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The ``permissions`` read (see the module doc); *sandboxed*: the agents inside the sandbox;
    *scoped*: ``{"agent"?, "project"?}`` — each permission's mode as it is for that agent and/or
    project (everywhere when empty; raises ShieldApiError for an unknown agent or a too-broad folder)."""
    settings = current()
    rules = as_section(settings)
    scope = _scope(scoped or {})
    return {
        "scope": {"agent": scope.agent, "project": scope.project, "words": scope.words(product_name)},
        "permissions": [_permission_row(settings, each, scope) for each in PERMISSIONS],
        "always_on": _listed(ALWAYS_ON),
        # refused in every mode, Audit included: the guard's own list (detection.ALWAYS_BLOCKED), never retyped
        "always_blocked": [{"name": rule.name, "why": rule.why, "permission": rule.permission}
                           for rule in detection.ALWAYS_BLOCKED],
        "never": _listed(NEVER),
        "not_controllable": _listed(NOT_CONTROLLABLE),
        "loosening_note": LOOSENING_NOTE,
        "rules": [_shown(row) for row in rules["permissions"]], "folders": [_shown(row) for row in rules["folders"]],
        "open_places": [_shown({"path": path}) for path in settings.open_places],
        "not_closed": [_shown(row) for row in not_closed() if row["path"] not in settings.open_places],
        "agents": [{"id": agent, "name": product_name(agent), "sandboxed": True, "modes": _mode_row(settings, agent)}
                   for agent in sandboxed],
        # every agent a rule may name (a HOOK permission reaches agents outside the sandbox too)
        "scope_agents": [{"id": agent, "name": product_name(agent), "sandboxed": agent in sandboxed}
                         for agent in (agent_hosts.HERMES_ID, *agent_hosts.BY_ID)],
        "hooks_only_note": HOOKS_ONLY_NOTE,
        "sandbox_unavailable": "",
        # rows of the stored setting that could not be read: each dropped alone, the rest in force
        "problems": list(problems()),
        "unread": [row.as_json() for row in unread()],   # the same rows, each with the id a clear takes as ``row``
    }


def not_here(view: dict[str, Any], why: str) -> dict[str, Any]:
    """*view* on a machine where agents can not be sandboxed (*why*, the platform's reason): every
    sandbox permission shown as not controllable, with that reason, and no never-list — none of them
    does anything here. The HOOK-route permissions and the self-protection rules (``always_on``)
    still hold: they are the hooks'.
    KI-660 (Linux round L1): the page offered macOS's whole catalogue with live
    Block / Ask / Allow buttons (Homebrew, AppleScript, "Services on this Mac", pbpaste…) and
    "ssh into this Mac … (probed on macOS 27.2)" on a Linux machine with no sandbox at all."""
    # The HOOK-route permissions are enforced by the hook judgement every agent passes through, not
    # by the sandbox, so they stay settable here (startup items, shell startup files, sudo writes …).
    permissions = [each if each["route"] == Route.HOOK.value else {**each, "controllable": False, "note": why}
                   for each in view["permissions"]]
    return {**view, "permissions": permissions, "never": [], "not_controllable": [], "agents": [], "sandbox_unavailable": why}


def _writer(name: str) -> Callable[[ShieldContext, Mapping[str, Any]], dict[str, Any]]:
    def write(_context: ShieldContext, body: Mapping[str, Any]) -> dict[str, Any]:
        return _write(name, body)
    return write


WRITES = ("permission-set", "permission-clear", "folder-set", "folder-clear", "open-place-accept", "open-place-clear")
API_WRITES = {name: _writer(name) for name in WRITES}
API_WEAKENING = {name: weakening(name) for name in WRITES}

__all__ = ["API_WEAKENING", "API_WRITES", "APPLIES", "APPLIES_LINE", "HOOKS_ONLY_NOTE", "LOOSENING_NOTE", "WRITES", "view", "weakening"]
