"""The typed records of sandbox permissions (no I/O here).

A **permission** is one named ability an agent inside Blackbox's sandbox may be given or refused
(Docker, global installs, the clipboard …). The person sets a :class:`Mode` for it per
:class:`Scope` (everywhere, one agent, one project folder, or one agent in one project); the most
specific rule wins in both directions (founder decision F6). Folder rules (:class:`FolderRule`)
only ever tighten: a folder kept out of reach or read-only.

Usage::

    rule = Rule("docker", Mode.ALLOW, Scope(agent="claude-code", project="~/work/shop"))
    settings = Settings(rules=(rule,))
    settings.mode(catalogue.BY_ID["docker"], "claude-code", "/Users/me/work/shop/api")   # Mode.ALLOW
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

from .....kernel.display_safety import non_ascii_beside


class Mode(str, Enum):
    """What happens when an agent uses a permission; :attr:`rank` orders them, most protective first."""

    BLOCK = "block"
    ASK = "ask"
    ALLOW = "allow"

    @property
    def rank(self) -> int:
        return list(Mode).index(self)


class Route(str, Enum):
    """How a permission is enforced: in the Seatbelt PROFILE (fixed when the agent starts), by a
    BROKER (Blackbox does the action outside the sandbox, after its checks), or by the HOOK
    judgement every agent's tool calls pass through, sandboxed or not (the findings named in
    :attr:`Permission.hook_findings`). A hook permission never opens the sandbox: what the
    sandbox's profile closes stays closed inside it."""

    PROFILE = "profile"
    BROKER = "broker"
    HOOK = "hook"


class Access(str, Enum):
    """What a folder rule leaves an agent: NONE (no read, no write) or READ (read only)."""

    NONE = "none"
    READ = "read"


class Choice(str, Enum):
    """The person's answer to a permission request (DEC-257, the founder's scope rule 2026-12-21): this one action, this
    agent type (in every project, or only this one with the project tick), every agent, or deny. ``always`` keeps its
    F3 meaning, this agent in this project, so an older companion app's answers mean what they meant."""

    ONCE = "once"
    AGENT = "agent"
    ALL = "all"
    ALWAYS = "always"
    KEEP_BLOCKED = "keep-blocked"


@dataclass(frozen=True)
class Permission:
    """One catalogue entry, explained in the person's words wherever it can be changed:

    * ``name`` and ``unlocks`` — what the agent may do when it is allowed;
    * ``when_blocked`` — what the agent meets while it is blocked (what changes if you block it);
    * ``cost`` — what can go wrong if you allow it (what changes if you relax it).

    Then its ``route``, its ``default`` mode (the strict starting point), the ``modes`` the person
    may pick, and ``refusal_kinds`` — the sandbox refusals (``agent_hooks`` kinds) that mean an agent
    wanted it. ``controllable`` is False until Blackbox can really enforce it on this OS; ``note``
    says why. ``hook_findings`` (HOOK route only): the ``Finding.matched`` or ``Finding.kind``
    values this permission decides — BLOCK refuses them, ALLOW records them as flags only."""

    id: str
    name: str
    unlocks: str
    cost: str
    route: Route
    default: Mode
    modes: tuple[Mode, ...]
    refusal_kinds: tuple[str, ...] = ()
    controllable: bool = True
    note: str = ""
    #: Takes a list of ports (local-ports only): the ports still reachable while it is blocked.
    ports: bool = False
    #: The broker acts when the person answers (the agent does not ask again): stopping a process.
    acts_on_answer: bool = False
    #: What the agent meets while this is blocked, in plain words (shown next to every control).
    when_blocked: str = ""
    #: HOOK route: the ``Finding.matched`` / ``Finding.kind`` values this permission decides.
    hook_findings: tuple[str, ...] = ()
    #: A rule may name ONE target of this permission (:data:`TARGET_KINDS`: "host", "item"); "" = it takes none.
    targets: str = ""
    #: The question that asks the person to allow it says its ``cost`` too: their yes counts only once told (BB-216).
    cost_told: bool = False


@dataclass(frozen=True)
class Never:
    """A place or ability no permission can unlock (rendered last in every profile)."""

    id: str
    name: str
    why: str


@dataclass(frozen=True)
class Scope:
    """Where a rule applies: an ``agent`` id ("" = every agent) and a ``project`` folder in its one
    canonical spelling (``~/work/shop`` or an absolute path; "" = every folder)."""

    agent: str = ""
    project: str = ""

    def specificity(self) -> tuple[int, int]:
        """Higher wins: agent+project > project > agent > everywhere; a longer project wins a tie."""
        level = (2 if self.project else 0) + (1 if self.agent else 0)
        return level, len(self.project)

    def project_path(self) -> str:
        """The project as an absolute path ("" for none)."""
        return os.path.expanduser(self.project) if self.project else ""

    def covers(self, agent: str, folder: str) -> bool:
        """True when this scope applies to *agent* working in absolute *folder*."""
        if self.agent and self.agent != agent:
            return False
        root = self.project_path()
        return not root or folder == root or folder.startswith(root.rstrip("/") + "/")

    def words(self, name_of: Callable[[str], str] = str) -> str:
        """``Claude Code in ~/work/shop`` / ``every AI agent``; *name_of* turns an agent id into its name."""
        who = name_of(self.agent) if self.agent else "every AI agent"
        return who + (f" in {self.project}" if self.project else "")


#: The kinds of target a rule may name, and the most characters one may have.
TARGET_HOST = "host"
TARGET_ITEM = "item"
TARGET_KINDS = (TARGET_HOST, TARGET_ITEM)
MAX_TARGET_CHARS = 200
#: What an item rule may name: the action and the kind of item (security review B1); only a read of a generic password
#: is ever allowed for good (:func:`target_lasts`).
ITEM_ACTIONS, ITEM_KINDS = ("read", "write", "delete"), ("generic", "internet")
LASTING_ITEM = "read/generic/"
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def canonical_target(kind: str, raw: object) -> Optional[str]:
    """*raw* as a target of *kind* in its one spelling, or None when it is not one. A caller compares the answer with
    what it was given and refuses any other spelling (LES-105): ``GitHub.com`` is not ``github.com``.

    * a host: lower-case letters, digits and hyphens in dot-separated labels (an IPv4 address reads as one), at most 253;
    * an item: ``<action>/<kind>/<name>`` (security review B1: a rule binds what is done and to which kind of item,
      never the name alone): *action* one of :data:`ITEM_ACTIONS`, *kind* one of :data:`ITEM_KINDS`, *name* printable
      text without leading or trailing space; at most :data:`MAX_TARGET_CHARS` in all."""
    if not isinstance(raw, str) or not raw:
        return None
    if kind == TARGET_HOST:
        host = raw.lower()
        return host if len(host) <= 253 and all(_HOST_LABEL.fullmatch(label) for label in host.split(".")) else None
    if kind == TARGET_ITEM:
        action, _, rest = raw.partition("/")
        item_kind, _, name = rest.partition("/")
        whole = action in ITEM_ACTIONS and item_kind in ITEM_KINDS and name and name == name.strip() and name.isprintable()
        return raw if whole and len(raw) <= MAX_TARGET_CHARS else None
    return None


def target_words(kind: str, target: str) -> str:
    """*target* as the person reads it: a host as it is; an item as what is done to which kind of item ("reading the
    keychain item “npm token”", "saving the internet password “github.com”")."""
    if kind != TARGET_ITEM or target.count("/") < 2:
        return target
    action, item_kind, name = target.split("/", 2)
    doing = {"read": "reading", "write": "saving", "delete": "deleting"}.get(action, action)
    return f"{doing} the {'internet password' if item_kind == 'internet' else 'keychain item'} “{non_ascii_beside(name)}”"


def target_lasts(kind: str, target: str) -> bool:
    """Whether a rule for *target* may be kept for good (offered as "this agent type" / "every agent"): every target but
    an item that is not a plain read of a generic password — writing, deleting and internet passwords (a browser's,
    for that host) are allowed once each (security review B1)."""
    return kind != TARGET_ITEM or target.startswith(LASTING_ITEM)


@dataclass(frozen=True)
class Rule:
    """The person's mode for one permission in one scope (``ports``: local-ports only). ``target``: the one host or
    item it decides ("" = the permission as a whole; only a permission with :attr:`Permission.targets`)."""

    permission: str
    mode: Mode
    scope: Scope = Scope()
    ports: tuple[int, ...] = ()
    target: str = ""

    @property
    def identity(self) -> tuple[str, Scope, str]:
        """What makes two rules the same rule: one per permission, scope and target."""
        return self.permission, self.scope, self.target


@dataclass(frozen=True)
class FolderRule:
    """A folder kept from agents in one scope: ``access`` NONE (no read or write) or READ (read only)."""

    path: str
    access: Access
    scope: Scope = Scope()


@dataclass(frozen=True)
class Settings:
    """Every rule and folder rule the person set (``agent_sandbox`` in the config). *open_places*: the
    places the person accepted open to agents on a machine whose kernel can not close them (Linux).
    Change one part with ``dataclasses.replace``, so the others stay."""

    rules: tuple[Rule, ...] = ()
    folders: tuple[FolderRule, ...] = ()
    open_places: tuple[str, ...] = ()

    def rule(self, permission: str, agent: str, folder: str, target: str = "") -> Optional[Rule]:
        """The rule that decides *permission* for *agent* in *folder* (and *target*, when it names one): the most
        specific one (F6) — the scope first, then a rule for this very target over one for the whole permission. So
        a block for one agent is never undone by an every-agent allow of one host. A rule for a target decides
        nothing for the permission as a whole (*target* ""), nor for another target."""
        found = [rule for rule in self.rules if rule.permission == permission and rule.target in ("", target)
                 and rule.scope.covers(agent, folder)]
        return max(found, key=lambda rule: (rule.scope.specificity(), bool(rule.target))) if found else None

    def mode(self, permission: Permission, agent: str = "", folder: str = "", target: str = "") -> Mode:
        """The effective mode: the deciding rule's, else the catalogue default."""
        rule = self.rule(permission.id, agent, folder, target)
        return rule.mode if rule is not None else permission.default

    def targets(self, permission: str) -> tuple[str, ...]:
        """Every target a rule for *permission* names."""
        return tuple(dict.fromkeys(rule.target for rule in self.rules if rule.permission == permission and rule.target))

    def strictest_mode(self, permission: Permission, folder: str = "") -> Mode:
        """The most protective mode any agent gets for *permission* in *folder*: what an asker that can not
        be named gets (LES-159), so a detached helper never escapes a stricter per-agent rule."""
        agents = {"", *(rule.scope.agent for rule in self.rules if rule.permission == permission.id)}
        return min((self.mode(permission, agent, folder) for agent in agents), key=lambda mode: mode.rank)

    def ports(self, permission: str, agent: str = "", folder: str = "") -> tuple[int, ...]:
        rule = self.rule(permission, agent, folder)
        return rule.ports if rule is not None else ()

    def folder_rules(self, agent: str, folder: str) -> tuple[FolderRule, ...]:
        """Every folder rule that applies to *agent* in *folder* (they only tighten, so all apply)."""
        return tuple(each for each in self.folders if each.scope.covers(agent, folder))


@dataclass(frozen=True)
class FolderLimits:
    """The folder rules in force for one agent in one folder, as canonical (real) paths: ``hidden``
    kept out (no read, no write), ``read_only`` readable only. The ONE answer both layers read —
    the sandbox profile (:class:`Allowances`) and the hook judgement — so they can not drift (LES-137)."""

    hidden: tuple[str, ...] = ()
    read_only: tuple[str, ...] = ()


@dataclass(frozen=True)
class Allowances:
    """What one profile lets through — the OS-neutral input a platform module renders.

    ``lifted``: the profile-route permissions that are allowed (everything else in the catalogue
    with a profile route is refused), and ``shell-startup`` where it allows (DEC-261: a HOOK permission the profile
    reads too, so an installer's write inside the sandbox can go through; ask and block keep the files closed); ``ports``: localhost ports reachable while local-ports is
    blocked; ``hidden`` / ``read_only``: canonical folders from folder rules; ``tool_folders`` /
    ``tool_globs``: the person's program folders, closed to writes while ``tool-folders`` is not allowed."""

    lifted: frozenset[str] = frozenset()
    #: The controllable profile-route permissions NOT allowed here: each is refused in the profile.
    refused: frozenset[str] = frozenset()
    ports: tuple[int, ...] = ()
    #: Blackbox's dashboard port: always reachable (the sandbox's own tools talk to it).
    dashboard_port: int = 0
    #: The agent's own egress proxy port while its internet limit is on (0: off): every other
    #: connection off this machine is refused, and local services only on the listed ports.
    egress_port: int = 0
    #: The agent's internet is limited but it has no proxy port (every port of the range is taken):
    #: every connection off this machine is refused outright, never left open (BB-048).
    internet_closed: bool = False
    hidden: tuple[str, ...] = ()
    read_only: tuple[str, ...] = ()
    tool_folders: tuple[str, ...] = ()
    tool_globs: tuple[str, ...] = ()
    #: While ``tool-folders`` is allowed: the paths in those folders that stay closed to writes all the same, each
    #: named for a program the person trusts or an agent CLI (``persistence_places.SHADOWED_PROGRAMS``, security
    #: review A5). Empty while the folders are closed whole (``tool_folders`` / ``tool_globs``).
    tool_shadows: tuple[str, ...] = ()
    #: Canonical places the person accepted open where this machine can not close them (Linux).
    open_places: tuple[str, ...] = ()
    #: The agent the profile is for ("" = the shared profile): strict home opens only its own folders.
    agent: str = ""


@dataclass(frozen=True)
class HookPermissions:
    """The HOOK-route permissions in force for one acting agent in one folder, read ONCE per tool
    call: ``modes`` maps each :attr:`Permission.hook_findings` value (a ``Finding.matched`` or
    ``Finding.kind``) to ``(permission id, mode)``. ``unreadable``: the setting could not be read,
    so every such finding is decided BLOCK (LES-159: unknown takes the protective branch).

    Usage::

        permissions.allowing("startup-item", "")   # "startup-items" when the person allowed it, else ""
        permissions.blocks("vulnerability")        # True while vulnerable-packages is blocked"""

    modes: tuple[tuple[str, str, Mode], ...] = ()
    unreadable: bool = False

    def _decided(self, names: tuple[str, ...]) -> list[tuple[str, Mode]]:
        return [(permission, mode) for name, permission, mode in self.modes if name and name in names]

    def allowing(self, *names: str) -> str:
        """The permission that lets a finding named *names* (its matched, its kind) through: "" unless
        every permission deciding it is ALLOW (two that disagree: the protective one wins)."""
        decided = [] if self.unreadable else self._decided(names)
        return decided[0][0] if decided and all(mode is Mode.ALLOW for _, mode in decided) else ""

    def asking(self, name: str) -> str:
        """The permission that asks the person about finding *name* ("" when none is on ask, one
        blocks it, or the setting is unreadable — those refuse)."""
        decided = [] if self.unreadable else self._decided((name,))
        return decided[0][0] if decided and all(mode is Mode.ASK for _, mode in decided) else ""

    def blocks(self, name: str) -> bool:
        """True when the permission deciding finding *name* is not ALLOW (or the setting is unreadable)."""
        return self.unreadable or any(mode is not Mode.ALLOW for _, mode in self._decided((name,)))


@dataclass(frozen=True)
class PermissionRequest:
    """An agent wanted a permission it does not have: what the person is asked about. ``pid``: the
    asking process — for ``stop-processes`` the process the agent wanted stopped."""

    id: str
    permission: str
    agent: str
    instance: str
    project: str
    what: str
    digest: str
    pid: int
    created: float
    #: The whole text the person must read before answering (an AppleScript), "" otherwise.
    detail: str = ""
    #: The one host or item asked for (a permission with targets), "" for the permission as a whole.
    target: str = ""
    #: When an unanswered request becomes a deny (``requests``: sooner while a command waits on it); 0 = not set.
    expires: float = 0.0
    #: The agent's OWN words for why it asks (the v1 ask), "" when Blackbox raised the request from what it saw. Shown
    #: marked as the agent's claim, never as Blackbox's; a request with one is limited per agent (``requests``).
    claim: str = ""


@dataclass(frozen=True)
class OnceGrant:
    """Allow once: bound to one permission, scope and exact request (``digest``), until ``expires``."""

    permission: str
    scope: Scope
    digest: str
    expires: float
    used: bool = False


@dataclass(frozen=True)
class PermissionChange:
    """One change of a permission, for the audit log."""

    permission: str
    scope: Scope
    before: str
    after: str
    approver: str = ""
    request: str = ""


__all__ = ["Access", "Allowances", "Choice", "FolderLimits", "FolderRule", "HookPermissions", "Mode", "Never", "OnceGrant", "Permission", "PermissionChange",
           "PermissionRequest", "Route", "Rule", "Scope", "Settings"]
