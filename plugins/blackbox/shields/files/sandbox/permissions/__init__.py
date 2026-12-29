"""Sandbox permissions: named abilities the person unlocks or locks for AI agents inside Blackbox's
sandbox — per agent, per project, or both (design "Sandbox permissions", 2026-11-23; founder
decisions F1–F9).

The sandbox is on by default and closes more than an agent sometimes needs (Docker, global
installs, the clipboard …). Each such ability is a :class:`~.model.Permission` in the
:mod:`.catalogue`, with a mode (block / ask / allow) the person sets per scope; the most specific
scope wins (F6). A permission is enforced either in the Seatbelt profile the agent starts in
(fixed at its start: a change applies at its next start) or by a broker that does the action
outside the sandbox after Blackbox's checks (applies at once). What no permission unlocks — the
never-list — is rendered last in every profile, so no rule can lift it.

Turning protection down waits for the person: :func:`section_weakening` is registered with the
approval gate for the whole ``agent_sandbox`` section (``approvals.SECTION_JUDGES``, wired by the
dashboard), and the permission endpoints judge each write the same way (:mod:`.judge`).

Pattern: **Facade** over the catalogue, the config section and the judge; the catalogue is a
table of **Strategy** records (data, no subclasses).

Usage::

    decide("docker", "claude-code", "/Users/me/work/shop")   # Mode.ASK
    hook_permissions("codex", "/Users/me/work/shop").allowing("startup-item")   # "" unless allowed
    section_weakening({"permissions": [...]})                  # why the change waits, or []
"""

from __future__ import annotations

import os

from .....kernel import agent_hosts, constants, persistence_places, settings as kernel_settings
from .....kernel.config import load_blackbox_config
from ... import mode as mode_module
from . import answers, catalogue, egress_ports, grants, requests
from .api import API_WEAKENING, API_WRITES, not_here, view
from .catalogue import BY_ID, NEVER, NOT_CONTROLLABLE, PERMISSIONS, profile_permissions
from .judge import loosened, section_weakening
from .model import (Access, Allowances, Choice, FolderLimits, FolderRule, HookPermissions, Mode, Permission, PermissionRequest, Route, Rule,
                    Scope, Settings, TARGET_HOST, TARGET_ITEM, canonical_target)
from .section import SECTION, current, validate_section

kernel_settings.SECTION_VALIDATORS[SECTION] = validate_section


def decide(permission: str, agent: str = "", folder: str = "") -> Mode:
    """The mode in force for *permission* when *agent* works in absolute *folder*; for a named agent whose folder could
    not be told ("") the strictest of everywhere and every project its rules name (security review B2)."""
    settings = current()
    return _deciding_mode(settings, permission, agent, folder, "") if agent and not folder else \
        settings.mode(BY_ID[permission], agent, folder)


def hook_permissions(agent: str = "", folder: str = "") -> HookPermissions:
    """The HOOK-route permissions in force for *agent* working in absolute *folder*, for the guard to
    read once per tool call. Never raises: a setting that can not be read answers
    ``HookPermissions(unreadable=True)``, which blocks every finding they decide (LES-159). They
    never reach a sandbox profile (:func:`allowances` reads only profile-route permissions)."""
    try:
        settings = current()
    except Exception:  # health: allow BLE001 -- an unreadable setting is decided protectively, never let through
        return HookPermissions(unreadable=True)
    return HookPermissions(tuple((name, each.id, settings.mode(each, agent, folder))
                                 for each in PERMISSIONS if each.route is Route.HOOK for name in each.hook_findings))


def folder_limits(settings: Settings, agent: str = "", folder: str = "") -> FolderLimits:
    """The folder rules that apply to *agent* working in absolute *folder* ("" = no project), as
    canonical paths (the kernel matches real paths): kept out, and read only unless also kept out.
    The sandbox profile (:func:`allowances`) and the hook judgement (``files.folder_rules``) both
    read this one answer (LES-137, F9)."""
    real = [(os.path.realpath(os.path.expanduser(each.path)), each.access) for each in settings.folder_rules(agent, folder)]
    hidden = tuple(dict.fromkeys(path for path, access in real if access is Access.NONE))
    read_only = tuple(dict.fromkeys(path for path, access in real if access is Access.READ and path not in hidden))
    return FolderLimits(hidden=hidden, read_only=read_only)


#: The HOOK-route permission the profile reads too (DEC-261): shell startup files open to writes where it allows.
SHELL_STARTUP_PERMISSION = "shell-startup"


def allowances(settings: Settings, agent: str = "", folder: str = "") -> Allowances:
    """What one profile lets through for *agent* working in absolute *folder* ("" = no project):
    the profile-route permissions in force as ALLOW, local-ports' reachable ports, and the folder
    rules that apply, as canonical paths (the kernel matches real paths). "Ask" is refused in the
    profile until the person answers (a profile is fixed when the agent starts)."""
    lifted = frozenset(each.id for each in profile_permissions() if settings.mode(each, agent, folder) is Mode.ALLOW)
    refused = frozenset(each.id for each in profile_permissions()) - lifted
    if settings.mode(BY_ID[SHELL_STARTUP_PERMISSION], agent, folder) is Mode.ALLOW:   # DEC-261: the profile reads it too
        lifted |= {SHELL_STARTUP_PERMISSION}
    limits = folder_limits(settings, agent, folder)
    tools = persistence_places.user_path_folders(os.path.realpath(os.path.expanduser("~")), os.environ.get("PATH", ""),
                                                 getattr(os, "getuid", lambda: -1)(), exclude=(os.path.realpath(constants.blackbox_home()),))
    # Allowed: the folders open, but never a name that would shadow a trusted program (security review A5).
    shadows = persistence_places.shadowing_paths(*tools) if "tool-folders" in lifted else ()
    if "tool-folders" in lifted:
        tools = ([], [])
    # The internet limit needs the agent's own proxy port (DEC-157); with the range full it is closed (BB-048).
    egress = egress_ports.port_for(agent) if agent and "internet" in refused else 0
    closed = bool(agent) and "internet" in refused and not egress
    return Allowances(lifted=lifted, refused=refused, ports=settings.ports("local-ports", agent, folder), egress_port=egress,
                      internet_closed=closed,
                      dashboard_port=load_blackbox_config().dashboard_port, hidden=limits.hidden, read_only=limits.read_only,
                      tool_folders=tuple(tools[0]), tool_globs=tuple(tools[1]), tool_shadows=shadows, agent=agent,
                      open_places=tuple(os.path.realpath(os.path.expanduser(place)) for place in settings.open_places))


def _scope_of(settings: Settings, permission: str, agent: str, folder: str, target: str = "") -> Scope:
    """The scope a request is for: the deciding rule's project, else *folder* in its one spelling."""
    rule = settings.rule(permission, agent, folder, target)
    project = rule.scope.project if rule is not None and rule.scope.project else _spelling(folder)
    return Scope(agent=agent, project=project)


def _open(permission: str, scope: Scope, instance: str, what: str, pid: int, detail: str = "", target: str = "",
          waiting: bool = False, claim: str = "") -> bool:
    opened = requests.raise_request(permission, scope.agent, instance, scope.project, what, pid, detail=detail, target=target,
                                    waiting=waiting, claim=claim)
    if opened is not None:
        answers.requested(opened)
    return opened is not None


def ask(permission: str, agent: str, instance: str, folder: str, what: str, pid: int = 0, even_on_allow: bool = False,
        claim: str = "") -> bool:
    """Opens a request for *permission* when it is on "ask" for *agent* in *folder* (*even_on_allow*:
    on "allow" too — a broker that must not act unasked); True when one was opened. *claim*: the agent's own words
    when it wrote the ask itself (shown marked as its claim, limited per agent: ``requests``)."""
    settings = current()
    mode = settings.mode(BY_ID[permission], agent, folder)
    if permission in NOT_ASKED_WHOLE or (mode is not Mode.ASK and not (even_on_allow and mode is Mode.ALLOW)):
        return False
    return _open(permission, _scope_of(settings, permission, agent, folder), instance, what, pid, claim=claim)


#: What a broker does with a request (:func:`broker_decision`).
ALLOWED, WAITING, REFUSED = "allow", "wait", "block"


def _deciding_mode(settings: Settings, permission: str, agent: str, folder: str, target: str) -> Mode:
    """The mode a broker decides by: an asker Blackbox could not name gets the strictest any agent gets (LES-159); a
    named one whose folder could not be told gets the strictest of everywhere and every project its rules name for
    *permission* (security review B2: naming another project never borrows that project's allow)."""
    if not agent:
        return settings.strictest_mode(BY_ID[permission], folder)
    if folder:
        return settings.mode(BY_ID[permission], agent, folder, target)
    projects = {""} | {rule.scope.project_path() for rule in settings.rules if rule.permission == permission and rule.scope.project}
    return min((settings.mode(BY_ID[permission], agent, each, target) for each in projects), key=lambda mode: mode.rank)


def broker_decision(permission: str, agent: str, instance: str, folder: str, what: str, pid: int = 0, show_whole: bool = False,
                    target: str = "") -> str:
    """For a broker asked to do *what* (Blackbox's own words for it, e.g. ``brew install tree``):
    :data:`ALLOWED` (the mode allows it, or the person allowed this exact request once — the grant
    is spent), :data:`REFUSED` (blocked, or the person kept it blocked lately, or the request
    bounds are reached) or :data:`WAITING` (a request is open: ask again shortly). *show_whole*: the
    person reads all of *what* before answering (an AppleScript), not only its first words. *target*: the one host
    or item it is for (a permission with targets): its own rule decides, and its request and cool-down are its own."""
    settings = current()
    # An asker Blackbox could not name takes the protective branch (review of the broker fix, LES-159): a target
    # rule never loosens it, since strictest_mode reads the permission as a whole.
    mode = _deciding_mode(settings, permission, agent, folder, target)
    if mode is not Mode.ASK:
        return ALLOWED if mode is Mode.ALLOW else REFUSED
    scope = _scope_of(settings, permission, agent, folder, target)
    if grants.use(permission, scope, requests.digest(permission, agent, scope.project, what)):
        return ALLOWED
    asked = requests.state(instance or agent, permission, target)
    if asked == requests.COOLING:
        return REFUSED
    opened = asked == requests.OPEN or _open(permission, scope, instance, what, pid, what if show_whole else "", target,
                                             waiting=True)   # the asker is held on the answer (security review A4)
    return WAITING if opened else REFUSED


#: Which permission a refusal kind asks for when several share it. ``open-app`` is listed by
#: open-links, open-apps AND user-apps; a bare LaunchServices refusal always means open-apps:
#: a link goes through Blackbox's ``open`` stand-in (never a bare refusal), and only the broker
#: can tell an app the person installed (it reads the bundle's owner), so ``user-apps`` is asked
#: by the broker itself (``brokered.open_apps``), never from a refusal the hook read.
_FIRST_FOR_KIND = {catalogue.KIND_OPEN_APP: "open-apps"}


#: Permissions a sandbox refusal never asks for as a whole. WHY: the keychain on "ask" means its own items only; an
#: "Allow once" of the whole keychain would start one launch with every item open, which is what that mode exists to
#: avoid. Its other items are asked one at a time by the keychain go-between (keychain-items; security review G6).
NOT_ASKED_WHOLE = frozenset({"keychain"})


def _asked_for(kind: str, agent: str) -> str:
    """The permission a refusal of *kind* asks for ("" when none can be asked). WHY not the Hermes agent for a broker's
    (BB-355): a bare refusal carries no request the broker could run, so Hermes was refused again whatever the answer."""
    wanted = _FIRST_FOR_KIND.get(kind) or next((each.id for each in PERMISSIONS if kind in each.refusal_kinds), "")
    if not wanted or not BY_ID[wanted].controllable or wanted in NOT_ASKED_WHOLE:
        return ""
    unreachable = BY_ID[wanted].route is Route.BROKER and not BY_ID[wanted].acts_on_answer   # stopping a process is done on the answer
    return "" if agent == agent_hosts.HERMES_ID and unreachable else wanted


#: How a refusal goes on (``agent_hooks.answer_retry_with``): the person is asked and an allow applies at once (a broker
#: or the hooks enforce it), or at the agent's next start (the sandbox profile holds it).
RETRY_NOW, RETRY_RESTART = "now", "restart"


def retry_route(kind: str, agent: str, folder: str) -> str:
    """How a refusal of *kind* for *agent* in *folder* goes on: :data:`RETRY_NOW` or :data:`RETRY_RESTART` while its
    permission is on "ask" there (the person is asked), "" otherwise (blocked by the person, or nothing to ask). An
    agent Blackbox could not name is judged by the strictest rule (LES-159)."""
    wanted = _asked_for(kind, agent)
    if not wanted:
        return ""
    settings = current()
    mode = settings.mode(BY_ID[wanted], agent, folder) if agent else settings.strictest_mode(BY_ID[wanted], folder)
    if mode is not Mode.ASK:
        return ""
    return RETRY_RESTART if BY_ID[wanted].route is Route.PROFILE else RETRY_NOW


def refused(kind: str, agent: str, instance: str, folder: str, pid: int = 0) -> bool:
    """A sandbox refusal of *kind* seen on *agent*'s call: asks the person when the permission it
    means is on "ask" (:func:`ask`); True when a request was opened."""
    wanted = _asked_for(kind, agent)
    if not wanted:
        return False
    return ask(wanted, agent, instance, folder, BY_ID[wanted].name, pid)


def _spelling(folder: str) -> str:
    """*folder* in the one spelling a rule stores ("" when it is too broad to be a project)."""
    return mode_module.canonical_item(folder) or ""


__all__ = [
    "ALLOWED",
    "API_WEAKENING",
    "API_WRITES",
    "BY_ID",
    "NEVER",
    "NOT_CONTROLLABLE",
    "PERMISSIONS",
    "REFUSED",
    "RETRY_NOW",
    "RETRY_RESTART",
    "SECTION",
    "TARGET_HOST",
    "TARGET_ITEM",
    "WAITING",
    "Access",
    "Allowances",
    "Choice",
    "FolderLimits",
    "FolderRule",
    "HookPermissions",
    "Mode",
    "Permission",
    "PermissionRequest",
    "Route",
    "Rule",
    "Scope",
    "Settings",
    "allowances",
    "answers",
    "ask",
    "broker_decision",
    "canonical_target",
    "catalogue",
    "current",
    "decide",
    "egress_ports",
    "folder_limits",
    "grants",
    "hook_permissions",
    "loosened",
    "not_here",
    "refused",
    "requests",
    "retry_route",
    "section_weakening",
    "stored",
    "validate_section",
    "view",
]
