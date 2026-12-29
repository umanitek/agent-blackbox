"""Attach / detach everything this machine has, in one call — and which targets an
automatic sweep may touch.

:func:`attach_all` / :func:`detach_all` run the Hermes and OpenClaw
discoverers and return a per-target report the CLI and dashboard render.
:func:`automatic_targets` is THE policy every automatic sweep (the dashboard's
rescan, its manual refresh) asks before it attaches anything; :func:`is_attached`
says whether a target has Blackbox switched on now.

Why automatic sweeps are narrow: every Hermes profile is its own trust and
credential boundary, so Blackbox joins one only when the operator names it
(``blackbox attach <home>``, ``--all``, the dashboard's per-agent switch) or
opts into ``auto_attach``. Left to itself a sweep only keeps already-attached
targets current (a fresh plugin copy after an upgrade) and never re-adds one
the operator switched off (:mod:`.declined`).
"""

from __future__ import annotations

import logging
import os
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Iterator, NamedTuple, Optional

from ..kernel import constants, yaml_files
from ..kernel.config import load_blackbox_config
from . import declined
from . import hermes_homes
from . import openclaw_bridge
from . import openclaw_discovery
from . import serial
from .entry_watch import WATCH
from .report import AttachReport

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


@serial.serialized
def attach_all(*, hermes: bool = True, openclaw: bool = True, dry_run: bool = False,
               explicit: bool = False, auto_attach: bool | None = None,
               include_declined: bool = False, leave_switched_off: bool = False) -> dict[str, Any]:
    """Attach Blackbox to the discovered targets this call may touch. Returns a combined report.

    * ``explicit=True`` — the operator's own ``blackbox attach`` — attaches every target,
      which also clears a switch-off (:mod:`.declined`); with ``leave_switched_off=True`` (an installer's run of that
      command: nobody was asked) a switched-off target is left as it is and listed under ``"left_off"``.
    * ``dry_run=True`` reports every target not switched off, and writes nothing; with
      ``include_declined=True`` the switched-off ones too, so a list of agents can offer to switch
      one back on. Every dry-run row then says ``"declined": bool``.
    * Otherwise this is an AUTOMATIC sweep and asks :func:`automatic_targets` (a full pass):
      with ``auto_attach`` off (the default) only targets already attached are refreshed and
      nothing new is joined (KI-492: ``blackbox dashboard`` runs at every login and used to
      attach every agent on the machine). *auto_attach* defaults to the saved setting.

    Each target is tried on its own: one whose attach raises is reported as its own row with ``ok`` False and
    ``error``, and the rest still run.
    """
    report: dict[str, Any] = {"hermes": [], "openclaw": [], "dry_run": dry_run}
    targets: list[Target] = []
    if hermes:
        targets += [("hermes", home) for home in hermes_homes.discover_hermes_homes()]
    if openclaw:
        targets += [("openclaw", workspace) for workspace in openclaw_discovery.discover_openclaw_workspaces()]
    if explicit:
        chosen = _not_left_off(targets, leave_switched_off, report)
    elif dry_run:
        chosen = [target for target in targets if include_declined or not declined.is_declined(*target)]
    else:
        targets = still_there(targets)
        WATCH.look(targets)   # an entry taken out since is put back and reported, not quietly joined again
        if auto_attach is None:
            auto_attach = load_blackbox_config().auto_attach
        allowed = automatic_targets(targets, (), reconcile=True, auto_attach=auto_attach)
        chosen = [target for target in targets if target in allowed]
    attach_one = {"hermes": hermes_homes.attach_hermes, "openclaw": openclaw_bridge.attach_openclaw}
    for kind, path in chosen:
        try:
            row = attach_one[kind](path, dry_run=dry_run) if explicit or dry_run else \
                WATCH.attach_again(kind, path, lambda: attach_one[kind](path))
        except Exception as exc:   # health: allow BLE001 -- one agent's broken folder never stops the others
            row = AttachReport(target=str(path), kind=kind, ok=False, error=str(exc))
        if dry_run and include_declined:
            row["declined"] = declined.is_declined(kind, path)
        report[kind].append(row)
    report["count"] = _protected_count(report)
    return report


@serial.serialized
def attach_named(paths: Iterable[str | Path], *, hermes: bool = True, openclaw: bool = True,
                 dry_run: bool = False, leave_switched_off: bool = False) -> dict[str, Any]:
    """Attach exactly the targets the operator named (``blackbox attach <home> …``).

    Each path's kind is inferred: a discovered OpenClaw workspace is ``openclaw``; a
    discovered Hermes home, or any folder holding a Hermes ``config.yaml``, is ``hermes``.
    Anything else is listed under ``"unknown"`` and nothing is written for it. Returns the
    :func:`attach_all` report shape plus ``"unknown"`` (the paths that were not agents).
    Naming a target the operator switched off earlier switches it back on (:mod:`.declined`), except with
    ``leave_switched_off=True``, as for :func:`attach_all`."""
    report: dict[str, Any] = {"hermes": [], "openclaw": [], "dry_run": dry_run, "unknown": []}
    workspaces = {declined.same_path(ws) for ws in openclaw_discovery.discover_openclaw_workspaces()}
    homes = {declined.same_path(home) for home in hermes_homes.discover_hermes_homes()}
    for raw in paths:
        path = Path(str(raw)).expanduser()
        key = declined.same_path(path)
        if key in workspaces:
            if openclaw and _not_left_off([("openclaw", path)], leave_switched_off, report):
                report["openclaw"].append(openclaw_bridge.attach_openclaw(path, dry_run=dry_run))
        elif key in homes or (path / "config.yaml").is_file():
            if hermes and _not_left_off([("hermes", path)], leave_switched_off, report):
                report["hermes"].append(hermes_homes.attach_hermes(path, dry_run=dry_run))
        else:
            report["unknown"].append(str(path))
    report["count"] = _protected_count(report)
    return report


def _not_left_off(targets: list[Target], leave: bool, report: dict[str, Any]) -> list[Target]:
    """*targets*, with *leave* without those the person switched off, which are added to *report*'s ``"left_off"``."""
    off = [target for target in targets if leave and declined.is_declined(*target)]
    for kind, path in off:
        row: dict[str, Any] = {"kind": kind, "target": str(path)}
        if kind == "hermes" and not report["dry_run"] and _enabled_by_the_installer(Path(path)):
            done = hermes_homes.detach_hermes(Path(path))
            if not done.get("ok"):
                row["error"] = str(done.get("error") or "it could not be switched off again")
        report.setdefault("left_off", []).append(row)
    return [target for target in targets if target not in off]


def _enabled_by_the_installer(home: Path) -> bool:
    """Whether the switched-off Hermes *home* is on only because an installer enabled the plugin there. WHY (BB-INSTALL-010):
    until 1.10 a detach took the plugin out of Hermes's list; an upgrade puts it back for the ``blackbox`` command, and a
    home without 1.10's mark (``command_only``) then ran the hooks again. Only this process's own home: an installer
    enables no other, so another one that is on was enabled by the person."""
    return declined.same_path(home) == declined.same_path(constants.hermes_home()) and is_attached("hermes", home)


#: One discovered target: (kind, path) with kind ``"hermes"`` or ``"openclaw"``.
Target = tuple[str, str]


class Switch(NamedTuple):
    """One agent to protect or not, as a request asked for it (:func:`switches`)."""

    kind: str
    target: str
    enabled: bool


def switches(rows: Any) -> list[Switch]:
    """*rows* (``[{"kind", "target", "enabled"}]``, from a request) as :class:`Switch`; a row naming
    no target is left out. Raises ValueError when ANY row is not an object whose ``enabled`` is a
    plain true or false: what can not be read plainly is never guessed, and then nothing changes."""
    if not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get("enabled"), bool) for row in rows):
        raise ValueError("targets must be a list of agents, each with enabled true or false")
    read = [Switch(str(row.get("kind") or "").lower(), str(row.get("target") or "").strip(), row["enabled"]) for row in rows]
    return [switch for switch in read if switch.target]


@serial.serialized
def set_protection(kind: str, target: str, enabled: bool) -> Optional[AttachReport]:
    """Switch protection of one agent on or off — THE dispatch by agent kind ("hermes" /
    "openclaw") the dashboard's rescan and its protection route share; None for a kind
    Blackbox does not know."""
    switch = {"hermes": (hermes_homes.detach_hermes, hermes_homes.attach_hermes),
              "openclaw": (openclaw_bridge.detach_openclaw, openclaw_bridge.attach_openclaw)}.get(str(kind).lower())
    return switch[bool(enabled)](Path(target)) if switch else None


class FoundAgent(NamedTuple):
    """One discovered agent (:func:`found_agent`): *path*, as discovery lists it, and *place*, the folder
    it really is (links resolved), with what tells that folder from another one put at its path.
    *on*: whether switching it off takes protection away now (:func:`_protected`; None: could not tell)."""

    kind: str
    path: Path
    place: str
    identity: Optional[tuple[int, int]]
    on: Optional[bool]


#: What :func:`found_agent` answered, for the duration of :func:`one_discovery` (None outside it).
_FOUND: ContextVar[Optional[dict[tuple[str, str], Optional[FoundAgent]]]] = ContextVar("blackbox_found_agents", default=None)


@contextmanager
def one_discovery() -> Iterator[None]:
    """Within this block (and the threads it hands work to) each named target is looked up once: the
    agent the approval gate judged and showed is the agent the route switches."""
    if _FOUND.get() is not None:
        yield
        return
    token = _FOUND.set({})
    try:
        yield
    finally:
        _FOUND.reset(token)


def _place(path: Path) -> tuple[str, Optional[tuple[int, int]]]:
    """Where *path* really is, and for a folder its identity on the disk (a config file is replaced
    whole by every save, so its own identity says nothing)."""
    place = declined.same_path(path)
    try:
        status = os.stat(place)
    except OSError:
        return place, None
    return place, (status.st_dev, status.st_ino) if stat.S_ISDIR(status.st_mode) else None


def _protected(kind: str, path: Path) -> Optional[bool]:
    """Whether switching this agent off changes anything: Blackbox is on in its config, or
    ``auto_attach`` is on and would protect it (the person has not switched it off). None when its
    state can not be read."""
    detach = {"hermes": hermes_homes.detach_hermes, "openclaw": openclaw_bridge.detach_openclaw}[kind]
    try:
        if kind == "hermes":
            yaml_files.load_for_edit(path / "config.yaml")   # raises when unreadable; the detach would read it as off
        report = detach(path, dry_run=True)
        if not report.get("ok"):
            return None
        return not report.get("already") or (load_blackbox_config().auto_attach and not declined.is_declined(kind, path))
    except Exception as exc:   # an unreadable config: the gate asks
        logger.debug("blackbox.attach: could not read the state of %s %s: %s", kind, path, exc, exc_info=True)
        return None


def found_agent(kind: str, target: str | Path) -> Optional[FoundAgent]:
    """The discovered agent *target* names, looked up once per :func:`one_discovery` block."""
    kind, asked = str(kind).lower(), str(target)
    memo = _FOUND.get()
    if memo is not None and (kind, asked) in memo:
        return memo[(kind, asked)]
    path = discovered_target(kind, asked)
    found = None if path is None else FoundAgent(kind, path, *_place(path), _protected(kind, path))
    if memo is not None:
        memo[(kind, asked)] = found
    return found


def apply_switches(wanted: Iterable[Switch]) -> list[AttachReport]:
    """Switch each agent of *wanted*, one report each, under the one attach lock: a sweep already under
    way never re-attaches one switched off meanwhile. Only an agent discovery finds on this machine,
    and only while its folder is still the one :func:`found_agent` found for this request. One that
    was already off then is left as it is: the pages send every agent they list."""
    rows: list[AttachReport] = []
    with serial.ATTACH_LOCK:
        for kind, target, enabled in wanted:
            found = found_agent(kind, target)
            if found is None:
                rows.append({"kind": kind, "target": target, "ok": False, "error": "not an agent Blackbox found on this machine"})
            elif not enabled and found.on is False:
                rows.append({"kind": kind, "target": str(found.path), "ok": True, "already": True})
            elif _place(found.path) != (found.place, found.identity):
                rows.append({"kind": kind, "target": target, "ok": False,
                             "error": "this agent's folder changed while the change was being made; nothing was changed, try again"})
            else:
                row = set_protection(kind, str(found.path), enabled)
                rows += [row] if row is not None else []
    return rows


def discovered_target(kind: str, target: str | Path) -> Optional[Path]:
    """The agent folder discovery found that *target* names (compared as :func:`declined.same_path`
    spells folders), or None when *kind* is unknown or no discovered agent of that kind is there.

    WHY: a route that switches protection on or off for a caller-named folder must act only on an
    agent this machine has, and on the folder discovery found, never on the caller's spelling —
    otherwise it copies the plugin and writes a config.yaml into any folder it is handed."""
    finders = {"hermes": hermes_homes.discover_hermes_homes, "openclaw": openclaw_discovery.discover_openclaw_workspaces}
    find = finders.get(str(kind).lower())
    if find is None or not str(target).strip():
        return None
    wanted = declined.same_path(target)
    return next((Path(path) for path in find() if declined.same_path(path) == wanted), None)


def is_attached(kind: str, target: str | Path) -> bool:
    """Whether Blackbox is switched on in this target's own config right now: a Hermes home it is
    enabled in and not detached from (``hermes_homes.is_on``), or an OpenClaw config OpenClaw would load it from
    (``openclaw_discovery.loads_blackbox``). An unreadable config reads as not attached (a sweep
    then leaves it alone)."""
    path = Path(str(target)).expanduser()
    try:
        if kind == "hermes":
            return hermes_homes.is_on(path, yaml_files.load_yaml(path / "config.yaml"))
        config_path = openclaw_discovery._openclaw_config_path(path)
        if not config_path.exists():
            return False
        return openclaw_discovery.loads_blackbox(openclaw_discovery._load_openclaw_config(config_path))
    except Exception as exc:   # a broken config is the operator's to fix; never a reason to write it
        logger.debug("blackbox.attach: could not read %s %s: %s", kind, path, exc, exc_info=True)
        return False


def still_there(targets: Iterable[Target]) -> list[Target]:
    """*targets* without those whose folder is gone, for an automatic sweep. WHY: Hermes's default home is listed even when it
    does not exist, for the person's own attach; a folder the person deleted is no agent that lost its entry, and no sweep
    makes it again. One that can not be looked at stays in: it is not known to be gone. It stays on the watch's record."""
    kept = []
    for kind, target in targets:
        try:
            os.stat(target)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            pass   # could not tell: judged by its settings, which says so
        kept.append((kind, target))
    return kept


def automatic_targets(current: Iterable[Target], known: Iterable[Target], *, reconcile: bool,
                      auto_attach: bool) -> set[Target]:
    """The targets an automatic sweep may attach this round.

    *current* is what discovery found now, *known* what the previous round found;
    *reconcile* is the periodic (or manual) full pass. A target the operator switched
    off is never included.

    * ``auto_attach`` on (the operator's explicit opt-in): newly appeared targets, and
      on a reconcile every target — the self-heal.
    * ``auto_attach`` off (the default): nothing new, ever; a reconcile re-hooks only
      targets already attached (keeps their plugin copy current).

        targets = automatic_targets(found, previous, reconcile=force, auto_attach=cfg.auto_attach)
    """
    current = set(current)
    if auto_attach:
        candidates = current if reconcile else current - set(known)
    else:
        candidates = {target for target in current if is_attached(*target)} if reconcile else set()
    return {target for target in candidates if not declined.is_declined(*target)}


@serial.serialized
def detach_all(
    *, hermes: bool = True, openclaw: bool = True, remove_files: bool = False, dry_run: bool = False, remove_command: bool = False
) -> dict[str, Any]:
    """Detach Blackbox from every discovered target. Returns a combined report. *remove_command*: uninstall's, see
    :func:`hermes_homes.detach_hermes`."""
    report: dict[str, Any] = {"hermes": [], "openclaw": [], "dry_run": dry_run}
    if hermes:
        for home in hermes_homes.discover_hermes_homes():
            report["hermes"].append(hermes_homes.detach_hermes(home, remove_files=remove_files, dry_run=dry_run,
                                                              remove_command=remove_command))
    if openclaw:
        for ws in openclaw_discovery.discover_openclaw_workspaces():
            report["openclaw"].append(openclaw_bridge.detach_openclaw(ws, dry_run=dry_run))
    return report


def _protected_count(report: dict[str, Any]) -> int:
    """Number of targets Blackbox is (now) protecting in an attach report."""
    total = 0
    for row in report.get("hermes", []):
        if row.get("ok"):
            total += 1
    for row in report.get("openclaw", []):
        if row.get("ok"):
            total += 1
    return total
