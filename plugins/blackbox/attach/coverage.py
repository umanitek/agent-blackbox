"""Which agents on this machine Blackbox protects, and which new ones it just protected (2026-11-19).

Product decision: "every new profile and every new instance, automatically, always protected moving forward".
With ``auto_attach`` on (the one yes the installers and Hermes Desktop's setup ask for), the dashboard's
sweep protects each new Hermes profile or OpenClaw workspace within a minute; this module is the
step that does it (:func:`protect_automatically`, called by that sweep) and remembers what it
protected, so the dashboard can say "New agent protected: Hermes · coder". :func:`coverage` is
what the dashboard shows next to its agents: the switch, every agent still unprotected (never one
the operator switched off — that was a choice), and the recent automatic protections.

Pattern: a small Observer-style log owned by one object with one lock (:class:`AutoProtected`);
everything else is plain functions over the discoverers. Memory only: a restart forgets the
"recent" list, never any protection (that lives in each agent's own config).

Usage::

    rows = protect_automatically(targets)       # the sweep: [{kind, target, already, error?}, ...]
    view = coverage()   # {"auto_attach": bool, "unprotected": [Agent], "recent": [Agent + seq + at]}
"""

from __future__ import annotations

import collections
import itertools
import logging
import threading
import time
from pathlib import Path
from typing import Any, Iterable, TypedDict

from ..kernel.config import load_blackbox_config, settings_known
from . import declined, entry_record, hermes_homes, openclaw_bridge, openclaw_discovery, plugin_copy, serial
from .entry_watch import WATCH
from .sweep import Target, attach_all, is_attached, set_protection

logger = logging.getLogger(__name__)

#: How many automatic protections the dashboard can still be told about.
RECENT_LIMIT = 50
#: The Hermes profile Blackbox's own assistant runs in (``blackbox chat``).
ASSISTANT_PROFILE = "agent-blackbox"


class Agent(TypedDict):
    """One agent as the dashboard names it: its kind, its folder and a label for people."""

    kind: str
    target: str
    label: str


class RecentAgent(Agent):
    """An agent the sweep protected by itself: *seq* rises by one each time, *at* is epoch seconds."""

    seq: int
    at: float


def agent_label(kind: str, target: str | Path) -> str:
    """"Hermes · coder", "Hermes (main)", "Blackbox assistant", "OpenClaw" (its default
    profile, ``~/.openclaw``) or "OpenClaw · work" (``~/.openclaw-work``)."""
    path = Path(str(target))
    if kind == "openclaw":
        profile = path.name.removeprefix(".openclaw").lstrip("-")
        return f"OpenClaw · {profile}" if profile else "OpenClaw"
    if path.parent.name == "profiles":
        return "Blackbox assistant" if path.name == ASSISTANT_PROFILE else f"Hermes · {path.name}"
    return "Hermes (main)"


def _agent(kind: str, target: str) -> Agent:
    return Agent(kind=kind, target=target, label=agent_label(kind, target))


class AutoProtected:
    """The recent automatic protections, newest last (see the module doc)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = itertools.count(1)
        self._recent: collections.deque[RecentAgent] = collections.deque(maxlen=RECENT_LIMIT)

    def note(self, kind: str, target: str) -> None:
        with self._lock:
            self._recent.append(RecentAgent(**_agent(kind, target), seq=next(self._seq), at=time.time()))

    def recent(self) -> list[RecentAgent]:
        with self._lock:
            return list(self._recent)


RECENT = AutoProtected()


@serial.serialized
def protect_automatically(targets: Iterable[Target]) -> list[dict[str, Any]]:
    """Protect each of *targets* (the sweep's choice from :func:`~.sweep.automatic_targets`) and
    note every one that was not protected before. Fail-open per target: one broken agent config
    never stops the others. Returns each target's attach row."""
    rows: list[dict[str, Any]] = []
    for kind, target in sorted(targets):
        # Asked BEFORE attaching: "not already" in the attach row also means "its entry was
        # rewritten" (OpenClaw rewrites its own config; the entry is then put back), and an
        # agent that was protected all along must not be announced as newly protected. One whose entry
        # was just taken out is on record: that is said as a removal (entry_watch).
        was_protected = is_attached(kind, target) or declined.key(kind, target) in entry_record.known()
        try:
            row = WATCH.attach_again(kind, target, lambda: set_protection(kind, target, True))
        except Exception as exc:   # health: allow BLE001 -- one agent's broken config never stops the sweep
            logger.warning("blackbox rescan: attach %s %s raised: %s", kind, target, exc)
            continue
        rows.append(row)
        if row.get("error"):
            logger.warning("blackbox rescan: attach %s %s failed: %s", kind, target, row["error"])
        elif not row.get("already"):
            logger.info("blackbox rescan: %s %s at %s", "refreshed" if was_protected else "auto-attached", kind, target)
            if not was_protected:
                RECENT.note(kind, target)
    return rows


def _discovered() -> list[Target]:
    found = [("hermes", str(home)) for home in hermes_homes.discover_hermes_homes()]
    return found + [("openclaw", str(ws)) for ws in openclaw_discovery.discover_openclaw_workspaces()]


def _openclaw_finds_blackbox(workspace: Path) -> bool:
    """Whether there is a whole Blackbox plugin where this OpenClaw looks: a load path in its config, or the copy
    ``openclaw plugins install`` keeps under ``extensions/`` (it writes no load path)."""
    config = openclaw_discovery._openclaw_config_path(workspace)
    plugins = openclaw_discovery._load_openclaw_config(config).get("plugins")
    load = plugins.get("load") if isinstance(plugins, dict) else None
    paths = load.get("paths") if isinstance(load, dict) else None
    named = [path for path in paths if openclaw_bridge._is_blackbox_openclaw_load_path(path)] if isinstance(paths, list) else []
    places = [*named, config.parent / "extensions" / "blackbox"]
    return any(plugin_copy._is_openclaw_plugin_dir(Path(place).expanduser()) for place in places)


def is_loaded(kind: str, target: str | Path) -> bool:
    """Whether Blackbox is switched on in this agent AND there is a plugin for it to load: what a person is told.

    WHY apart from :func:`~.sweep.is_attached` (BB-215): a catalog install holds no OpenClaw plugin, so its OpenClaw
    is switched on with nothing to load, and was shown as attached. The sweep keeps asking ``is_attached``: refreshing
    an agent that is switched on is what writes a load path again after the folder it named has moved."""
    if not is_attached(kind, target):
        return False
    try:
        return kind != "openclaw" or _openclaw_finds_blackbox(Path(str(target)).expanduser())
    except (OSError, ValueError) as exc:   # the config changed since is_attached read it
        logger.debug("blackbox.attach: could not read what %s loads: %s", target, exc)
        return False


def coverage() -> dict[str, Any]:
    """``{"auto_attach", "unprotected", "recent"}`` — the switch, every discovered agent Blackbox
    does not protect that the operator did NOT switch off, and the recent automatic protections.
    ``auto_attach`` is None while the saved settings are not read yet (L8, BB-LINUX-PENDING-525349:
    right after an upgrade it read false for a moment — the default, not the person's choice)."""
    unprotected = [_agent(kind, target) for kind, target in _discovered()
                   if not is_loaded(kind, target) and not declined.is_declined(kind, target)]
    auto_attach = load_blackbox_config().auto_attach if settings_known() else None
    return {"auto_attach": auto_attach, "unprotected": unprotected, "recent": RECENT.recent()}


def protect_all() -> dict[str, Any]:
    """The person's "protect every agent, now and later": save ``auto_attach`` on (the one writer the installers'
    ``blackbox attach --all --auto`` uses) and protect every agent found now, except one the person switched off.
    Answers ``{"saved", "protected", "errors"}``: whether the yes was saved, how many agents the pass protected and
    every error, so a half that failed is never reported as done (LES-PENDING-d28c14). :func:`attach_all` tries each
    agent on its own, so one that fails is named in ``errors`` and the others still run."""
    from ..kernel import settings
    saved = settings.write_settings({"auto_attach": True})
    if not saved.get("ok"):
        return {"saved": False, "protected": 0, "errors": [str(error) for error in saved.get("errors") or ["could not save"]]}
    report = attach_all(auto_attach=True)   # automatic: an agent switched off stays off
    failed = [f"{agent_label(kind, str(row.get('target') or ''))}: {row.get('error') or row.get('note') or 'not protected'}"
              for kind in ("hermes", "openclaw") for row in report.get(kind, []) if row.get("error") or row.get("ok") is False]
    return {"saved": True, "protected": int(report.get("count") or 0), "errors": failed}


def attached_lines(found: Iterable[tuple[str, Iterable[Path]]]) -> list[str]:
    """What ``blackbox status`` says of the agents *found* (each kind with its folders): the ones that load Blackbox, by
    attach's own check (:func:`is_loaded`); one switched on with no plugin to load is said NOT protected (BB-215)."""
    lines = []
    for kind, targets in found:
        switched_on = [target for target in targets if is_attached(kind, target)]
        loaded = [target for target in switched_on if is_loaded(kind, target)]
        lines += [f"  attached ({kind}): {len(loaded)}", *(f"      - {path}" for path in loaded)]
        lines += [f"  !! NOT protected:  {path} (switched on, but there is no Blackbox plugin for it to load)"
                  for path in switched_on if path not in loaded]
    return lines
