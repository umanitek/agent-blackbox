"""The person's sandbox permissions in the config: ``plugins.entries.blackbox.agent_sandbox``.

::

    agent_sandbox:
      permissions:   # at most 200; a permission not named keeps its catalogue default
        - {permission: docker, mode: allow, agent: claude-code, project: "~/work/shop"}
        - {permission: global-installs, mode: ask}
        - {permission: local-ports, mode: block, ports: [5432, 3000]}
      folders:       # at most 100; they only tighten
        - {path: "~/clients", access: none}
        - {path: "~/work/shop/secrets", access: read, agent: codex}
      open_places:   # at most 50; only where this computer can not close one
        - "~/odd/mount"

:func:`validate_section` is the settings writer's validator (``kernel.settings.SECTION_VALIDATORS``):
every permission is in the catalogue and controllable, every mode one it allows, ports only on
local-ports (1–65535, at most 32), every agent a known one, every project and folder in its ONE
canonical spelling (LES-105: refused otherwise, never rewritten) and not too broad, no folder rule
on Blackbox's own places, one rule per (permission, agent, project). ``open_places`` names places an
agent may start with although the kernel could not close them (Linux; the launcher still closes each one
it can): adding one waits for the person's approval. :func:`current` reads the
setting for enforcement ROW BY ROW: a row that does not read cleanly is dropped alone and named in
:func:`problems` (the card shows them), every other rule and folder rule stays in force, and of two
rules for one permission, agent and project the more protective wins (independent review
2026-11-26, finding 4: one bad row used to drop every rule, ``docker: block`` and folder rules with
it). Until the person sets Homebrew here, its mode is read from the older
``agent_packages.installs`` (off → block), so nothing changes on upgrade.

Usage::

    settings = current()                      # Settings
    errors: list[str] = []
    clean = validate_section(raw, errors)     # {"permissions": [...], "folders": [...]}
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, replace
from typing import Any, Mapping, Optional

from .....kernel import agent_hosts, constants
from .....kernel.config import shield_entry
from .....kernel.canonical_json import canonical_json
from .....kernel.display_safety import named, show_hidden
from ... import mode as mode_module
from .catalogue import BY_ID, THIS_MACHINE
from .model import Access, FolderRule, Mode, Rule, Scope, Settings, canonical_target

SECTION = "agent_sandbox"
RULES, FOLDERS, OPEN_PLACES = "permissions", "folders", "open_places"
#: In a section to SAVE only, never stored: the ids (:class:`UnreadRow`) of the unreadable rows to take out.
REMOVE = "remove"
MAX_RULES, MAX_FOLDERS, MAX_PORTS, MAX_OPEN_PLACES = 200, 100, 32, 50
_LIMIT = {RULES: MAX_RULES, FOLDERS: MAX_FOLDERS}
_KEYS = frozenset({RULES, FOLDERS, OPEN_PLACES})
#: ssh into this Mac: in the never-list (F7), so no local-ports rule may list it.
NEVER_PORT = 22
#: What the section may hold, as an error says it.
_HOLDS = f"{SECTION} holds {RULES}, {FOLDERS} and {OPEN_PLACES}"
_RULE_KEYS = frozenset({"permission", "mode", "agent", "project", "ports", "target"})
_FOLDER_KEYS = frozenset({"path", "access", "agent", "project"})
#: The older Homebrew setting (``packages.SETTING`` values) read until a homebrew rule exists.
LEGACY_SECTION, LEGACY_KEY = "agent_packages", "installs"
_LEGACY = {"off": Mode.BLOCK, "ask": Mode.ASK, "allow": Mode.ALLOW}


def known_agent(agent: str) -> bool:
    return agent in agent_hosts.BY_ID or agent == agent_hosts.HERMES_ID


def _own_places() -> tuple[str, ...]:
    return tuple(os.path.realpath(path) for path in (constants.blackbox_home(), constants.hermes_root()))


def _scope(row: Mapping[str, Any], errors: list[str], where: str) -> Optional[Scope]:
    agent, project = row.get("agent") or "", row.get("project") or ""
    if not isinstance(agent, str) or (agent and not known_agent(agent)):
        errors.append(f"{where}: unknown agent {agent!r}")
        return None
    if not isinstance(project, str) or "\t" in project or (project and mode_module.canonical_item(project) != project):
        errors.append(f"{where}: name the project folder as {mode_module.canonical_item(project) or 'one folder under ~/ or /'}")
        return None
    return Scope(agent=agent, project=project)


def _rule(row: Any, errors: list[str], where: str) -> Optional[Rule]:
    if not isinstance(row, Mapping) or set(row) - _RULE_KEYS:
        errors.append(f"{where}: a rule has permission, mode and optionally agent, project and ports")
        return None
    permission = BY_ID.get(str(row.get("permission")))
    if permission is None:
        errors.append(f"{where}: unknown permission {row.get('permission')!r}")
        return None
    if not permission.controllable:
        errors.append(f"{where}: {permission.name} is {permission.note}")
        return None
    mode = next((each for each in permission.modes if each.value == row.get("mode")), None)
    if mode is None:
        errors.append(f"{where}: {permission.name} can be set to {', '.join(each.value for each in permission.modes)}")
        return None
    ports = row.get("ports") or []
    if ports and not permission.ports:
        errors.append(f"{where}: only local-ports takes ports")
        return None
    if not isinstance(ports, list) or len(ports) > MAX_PORTS or \
            not all(isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 for port in ports):
        errors.append(f"{where}: ports are at most {MAX_PORTS} numbers from 1 to 65535")
        return None
    if NEVER_PORT in ports:
        errors.append(f"{where}: port {NEVER_PORT} (ssh into {THIS_MACHINE}) is never reachable from the sandbox")
        return None
    target = row.get("target", "")
    if "target" in row and (not permission.targets or canonical_target(permission.targets, target) != target):
        errors.append(f"{where}: " + (f"name one {permission.targets} in its one spelling" if permission.targets
                                      else f"{permission.name} takes no target"))
        return None
    scope = _scope(row, errors, where)
    return None if scope is None else Rule(permission.id, mode, scope, tuple(sorted(set(ports))), target)


def _folder(row: Any, errors: list[str], where: str) -> Optional[FolderRule]:
    if not isinstance(row, Mapping) or set(row) - _FOLDER_KEYS:
        errors.append(f"{where}: a folder rule has path, access and optionally agent and project")
        return None
    path = row.get("path")
    if not isinstance(path, str) or mode_module.canonical_item(path) != path:
        errors.append(f"{where}: name the folder as {mode_module.canonical_item(path) or 'one folder under ~/ or /'}")
        return None
    real = os.path.realpath(os.path.expanduser(path))
    if any(real == own or real.startswith(own + "/") for own in _own_places()):
        errors.append(f"{where}: Blackbox's own places are already closed to agents")
        return None
    access = next((each for each in Access if each.value == row.get("access")), None)
    if access is None:
        errors.append(f"{where}: access is none or read")
        return None
    scope = _scope(row, errors, where)
    return None if scope is None else FolderRule(path, access, scope)


def _open_place(path: Any, errors: list[str], where: str) -> Optional[str]:
    if not isinstance(path, str) or mode_module.canonical_item(path) != path:
        errors.append(f"{where}: name the place as {mode_module.canonical_item(path) or 'one file or folder under ~/ or /'}")
        return None
    return path


def parse(raw: Any, errors: list[str]) -> Settings:
    """*raw* (the section as stored or sent) as :class:`Settings`; every problem appended to *errors*."""
    if not isinstance(raw, Mapping) or set(raw) - _KEYS:
        errors.append(_HOLDS)
        return Settings()
    rows, folder_rows, open_rows = raw.get(RULES) or [], raw.get(FOLDERS) or [], raw.get(OPEN_PLACES) or []
    if not isinstance(open_rows, list) or len(open_rows) > MAX_OPEN_PLACES:
        errors.append(f"{SECTION}.{OPEN_PLACES}: at most {MAX_OPEN_PLACES} places")
        open_rows = []
    if not isinstance(rows, list) or len(rows) > MAX_RULES:
        errors.append(f"{SECTION}.{RULES}: at most {MAX_RULES} rules")
        rows = []
    if not isinstance(folder_rows, list) or len(folder_rows) > MAX_FOLDERS:
        errors.append(f"{SECTION}.{FOLDERS}: at most {MAX_FOLDERS} folder rules")
        folder_rows = []
    rules = [rule for index, row in enumerate(rows) if (rule := _rule(row, errors, f"{SECTION}.{RULES}[{index}]"))]
    folders = [each for index, row in enumerate(folder_rows) if (each := _folder(row, errors, f"{SECTION}.{FOLDERS}[{index}]"))]
    if len({rule.identity for rule in rules}) != len(rules):
        errors.append(f"{SECTION}.{RULES}: one rule per permission, agent, project and target")
    if len({(each.path, each.scope) for each in folders}) != len(folders):
        errors.append(f"{SECTION}.{FOLDERS}: one rule per folder, agent and project")
    places = [each for index, row in enumerate(open_rows) if (each := _open_place(row, errors, f"{SECTION}.{OPEN_PLACES}[{index}]"))]
    return Settings(tuple(rules), tuple(folders), tuple(dict.fromkeys(places)))


def as_section(settings: Settings) -> dict[str, list[Any]]:
    """*settings* as the config section (the shape :func:`parse` reads back)."""
    def scope(each: Scope) -> dict[str, str]:
        return {key: value for key, value in (("agent", each.agent), ("project", each.project)) if value}
    return {RULES: [{"permission": rule.permission, "mode": rule.mode.value, **scope(rule.scope),
                     **({"ports": list(rule.ports)} if rule.ports else {}), **({"target": rule.target} if rule.target else {})}
                    for rule in settings.rules],
            FOLDERS: [{"path": each.path, "access": each.access.value, **scope(each.scope)} for each in settings.folders],
            **({OPEN_PLACES: list(settings.open_places)} if settings.open_places else {})}


def validate_section(raw: Any, errors: list[str]) -> dict[str, Any]:
    """The settings writer's validator for ``agent_sandbox``: the section to write, or ``{}`` with *errors*.

    A save never changes a rule it was not asked to change: a rule of *raw* that is stored already is
    written as it is stored, and a stored row that can not be read now (its project's folder is a link
    at the moment, say) stays as it is, in its place. A rule that would not fit within the limit beside
    them is refused, never pushed past it."""
    found: list[str] = []
    held = shield_entry().get(SECTION)
    held = held if isinstance(held, Mapping) else {}
    remove = raw.get(REMOVE) if isinstance(raw, Mapping) else None
    if isinstance(raw, Mapping):   # a kept row is never asked for: it stays unless :data:`REMOVE` names it
        raw = {**{key: value for key, value in raw.items() if key != REMOVE},
               **{key: _without(raw[key], [row for row, rule in _read_rows(held.get(key), key) if rule is None]) for key in (RULES, FOLDERS) if key in raw},
               **({OPEN_PLACES: _without(raw[OPEN_PLACES], _unreadable_places(held))} if OPEN_PLACES in raw else {})}
    settings = parse(raw, found)
    rows, gone = as_section(settings), remove if isinstance(remove, list) else []
    out: dict[str, Any] = {key: _as_stored(wanted, rows[key], held.get(key), key, gone, found)
                           for key, wanted in ((RULES, settings.rules), (FOLDERS, settings.folders))}
    # WHY here too: the lists above are the only ones written, and an accepted place would go. One stored that
    # does not read cleanly now stays, as a rule does, unless the request names it.
    places = [*settings.open_places, *(row for row in _unreadable_places(held) if _row_id(OPEN_PLACES, row) not in gone)]
    # WHY always, an empty list too: the settings writer deep-merges this section, so a list left out keeps the stored
    # one — taking back the last accepted place said "Saved" and left it open to agents.
    out[OPEN_PLACES] = list(dict.fromkeys(places))
    errors.extend(found)
    return {} if found else out


@dataclass(frozen=True)
class UnreadRow:
    """A stored row the setting in force leaves out: *id* names it in a request (:data:`REMOVE`),
    *key* is the list it is in, *text* the row for a person, *why* what keeps it from being read."""

    id: str
    key: str
    row: Any
    why: str

    @property
    def text(self) -> str:
        shown = ", ".join(f"{key}: {value}" for key, value in self.row.items()) if isinstance(self.row, Mapping) else self.row
        return named(shown)

    def as_json(self) -> dict[str, str]:
        return {"id": self.id, "list": self.key, "text": show_hidden(self.text), "why": show_hidden(self.why)}


def _row_id(key: str, row: Any) -> str:
    return hashlib.sha256(canonical_json([key, row]).encode("utf-8")).hexdigest()[:16]


def unread() -> list[UnreadRow]:
    """Every stored row the setting in force leaves out, each listed once."""
    held = shield_entry().get(SECTION)
    found: dict[str, UnreadRow] = {}
    for row in _unreadable_places(held if isinstance(held, Mapping) else {}):
        why: list[str] = []
        _open_place(row, why, "")
        found.setdefault(_row_id(OPEN_PLACES, row), UnreadRow(_row_id(OPEN_PLACES, row), OPEN_PLACES, row,
                                                              why[0].lstrip(": ") if why else "past the limit of places"))
    for key in (RULES, FOLDERS) if isinstance(held, Mapping) else ():
        for index, (row, rule) in enumerate(_read_rows(held.get(key), key)):
            if rule is not None and index < _LIMIT[key]:
                continue
            why: list[str] = []
            (_rule if key == RULES else _folder)(row, why, "")
            found.setdefault(_row_id(key, row), UnreadRow(_row_id(key, row), key, row, why[0].lstrip(": ") if why else "past the limit of rules"))
    return list(found.values())


def _unreadable_places(held: Mapping[str, Any]) -> list[Any]:
    """The stored accepted places the setting in force leaves out: not in their one spelling now, or past the limit."""
    rows = held.get(OPEN_PLACES)
    rows = rows if isinstance(rows, list) else []
    return [row for index, row in enumerate(rows) if index >= MAX_OPEN_PLACES or _open_place(row, [], "") is None]


def _read_rows(rows: Any, key: str) -> list[tuple[Any, Optional[Rule | FolderRule]]]:
    """Every stored row of list *key*, in order, with the rule it reads as now (None: it can not be read)."""
    stored_rows = rows if isinstance(rows, list) else [] if rows is None else [rows]
    return [(row, (_rule if key == RULES else _folder)(row, [], "")) for row in stored_rows]


def _without(rows: Any, left_out: list[Any]) -> Any:
    return [row for row in rows if row not in left_out] if isinstance(rows, list) else rows


def _identity(rule: Rule | FolderRule) -> tuple[str, Scope, str]:
    return rule.identity if isinstance(rule, Rule) else (rule.path, rule.scope, "")


def _as_stored(wanted: tuple[Any, ...], rows: list[dict[str, Any]], stored_rows: Any, key: str, gone: list[Any],
               errors: list[str]) -> list[Any]:
    """The list to write for the rules *wanted* (*rows*: the same ones, written out), in the stored order:
    a rule stored already as its stored row (every one, when it is stored twice), a changed one in its
    place, every row the setting in force leaves out as it is (unless *gone* has its id), new ones last."""
    read = _read_rows(stored_rows, key)
    held: dict[tuple[str, Scope, str], list[Any]] = {}
    for _, rule in read[:_LIMIT[key]]:
        if rule is not None:
            held.setdefault(_identity(rule), []).append(rule)
    same = {_identity(rule): (_most_protective(tuple(held[_identity(rule)])) if key == RULES else held[_identity(rule)])[0] == rule
            for rule in wanted if _identity(rule) in held}
    new = {_identity(rule): row for rule, row in zip(wanted, rows)}
    out: list[Any] = []
    for index, (row, rule) in enumerate(read):
        if rule is None or index >= _LIMIT[key]:
            out += [] if _row_id(key, row) in gone else [row]
        elif _identity(rule) in new or same.get(_identity(rule)):
            replacement = new.pop(_identity(rule), None)
            out += [row] if same[_identity(rule)] else [] if replacement is None else [replacement]
    if new and len(out) + len(new) > _LIMIT[key]:
        errors.append(f"{SECTION}.{key}: at most {_LIMIT[key]}, and the stored ones that can not be read count too: take one out first")
    return out + list(new.values())


def stored() -> Optional[Settings]:
    """The setting in force, for judging a change against: the rows that read cleanly (:func:`unread`:
    the others). None when the section, or one of its lists, can not be read at all."""
    raw = shield_entry().get(SECTION)
    if raw is not None and not (isinstance(raw, Mapping) and all(isinstance(raw.get(key) or [], list) for key in (RULES, FOLDERS, OPEN_PLACES))):
        return None
    return current()


def _salvaged(raw: Any, errors: list[str]) -> Settings:
    """Every row of *raw* that reads cleanly (the first :data:`MAX_RULES` / :data:`MAX_FOLDERS`),
    duplicates folded to the most protective; every problem appended to *errors*."""
    if not isinstance(raw, Mapping):
        errors.append(_HOLDS)
        return Settings()
    if set(raw) - _KEYS:
        errors.append(f"{_HOLDS} (the rest is ignored)")
    trimmed: dict[str, Any] = {}
    for key, limit in ((RULES, MAX_RULES), (FOLDERS, MAX_FOLDERS), (OPEN_PLACES, MAX_OPEN_PLACES)):
        rows = raw.get(key) or []
        if not isinstance(rows, list):
            errors.append(f"{SECTION}.{key} is a list")
            rows = []
        elif len(rows) > limit:
            errors.append(f"{SECTION}.{key}: at most {limit}; the rest is ignored")
        trimmed[key] = rows[:limit]
    settings = parse(trimmed, errors)
    return replace(settings, rules=_most_protective(settings.rules), folders=tuple(dict.fromkeys(settings.folders)))


def in_force(raw: Any) -> Settings:
    """What *raw*, a section as written, puts in force: every row that reads cleanly."""
    return _salvaged(raw, [])


def _most_protective(rules: tuple[Rule, ...]) -> tuple[Rule, ...]:
    """One rule per (permission, scope): the lower mode rank wins; two equal ones keep only the
    ports both name (a port is an exception to a block)."""
    kept: dict[tuple[str, Scope, str], Rule] = {}
    for rule in rules:
        key = rule.identity
        other = kept.get(key)
        if other is None or rule.mode.rank < other.mode.rank:
            kept[key] = rule
        elif rule.mode == other.mode:
            kept[key] = replace(other, ports=tuple(port for port in other.ports if port in rule.ports))
    return tuple(kept.values())


def _read() -> tuple[Settings, tuple[str, ...]]:
    raw = shield_entry().get(SECTION)
    if raw is None:
        return with_legacy(Settings()), ()
    errors: list[str] = []
    settings = _salvaged(raw, errors)
    return with_legacy(settings), tuple(errors)


def current() -> Settings:
    """The setting in force: every stored row that reads cleanly (see the module doc)."""
    return _read()[0]


def problems() -> tuple[str, ...]:
    """What in the stored setting could not be read (each row dropped, the rest in force); () when clean."""
    return _read()[1]


def with_legacy(settings: Settings) -> Settings:
    """Homebrew's everywhere-rule from ``agent_packages.installs`` while the person has not set one here."""
    if any(rule.permission == "homebrew" and rule.scope == Scope() for rule in settings.rules):
        return settings
    legacy = shield_entry().get(LEGACY_SECTION)
    value = legacy.get(LEGACY_KEY) if isinstance(legacy, Mapping) else None
    if value not in _LEGACY:
        return settings
    return replace(settings, rules=settings.rules + (Rule("homebrew", _LEGACY[value]),))


__all__ = ["FOLDERS", "MAX_FOLDERS", "MAX_OPEN_PLACES", "MAX_PORTS", "MAX_RULES", "OPEN_PLACES", "REMOVE", "RULES", "SECTION", "UnreadRow",
           "as_section", "current", "in_force", "known_agent", "parse", "problems", "stored", "unread", "validate_section", "with_legacy"]
