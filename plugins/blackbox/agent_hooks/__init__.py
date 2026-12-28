"""Agent Hooks: Blackbox protects the coding agents on this machine through their own hooks.

Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot CLI, Windsurf, Cline and OpenCode each run
a command (or plugin) before and after every tool call. Blackbox installs ONE small runner there
(:mod:`.runner`) that asks the local dashboard, which judges the call with the same guard a Hermes
agent gets (``guard.tool_call_verdict``) and records the event under the agent's name
(:mod:`.events`). Adapter pattern: each agent is a data record (:mod:`.hosts`) plus a payload and
answer mapping in the runner; the judgement exists once.

Honest states (:func:`rows`): ``available`` (the agent is here, not hooked), ``hooked`` (Blackbox's
hooks are in its config), ``trust-required`` (hooked, but the agent asks its user to trust new
hooks and none has run yet), ``connected`` (a hook event arrived lately — the only state that
proves protection), ``degraded`` (the hook cannot run, or its events fail), ``off`` (the user
stopped protecting it). Blackbox broken: the agent keeps working; a call it could not judge or read: refused.

Usage::

    from plugins.blackbox import agent_hooks
    agent_hooks.rows()                           # what /api/agent-hooks lists
    agent_hooks.set_protection("cursor", True)   # install (False: remove and keep it off)
    agent_hooks.sweep()                          # hook every agent found, unless switched off
    agent_hooks.answer_event(body, Sender(port, 9700))   # one event over HTTP: answered now, recorded after
                                                 # only when that agent's runner sent it (DEC-144)
    agent_hooks.record_event(body)               # …or answered and recorded before returning
"""

from __future__ import annotations

import json
import logging
import shlex
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..kernel import constants, engine_link
from ..kernel.bounded_files import atomic_write, maybe_unfinished, narrow_mode
from .. import audit
from ..kernel.config import hook_payload_limit_mb, load_blackbox_config
from . import hermes_sessions, judge_python, launcher, owners, process_facts, profiles, prompt_text, tracking, versions
from .instances import entry_id, instance_of
from .launcher import mark as no_python_mark, unchecked as hook_gap
from .observe import Sender, hook_trust
from .observe.launched import SandboxedProcess, still_sandboxed
from .observe.asker import Asker, launch_folder, process_asker, process_started, who_asks
from .protect import config_edit, foreign_hooks, hook_watch, own_files, recorder, spool, unverified
from .protect.identity import LOOKUP_FILE, LOOKUP_SOURCES
from .protect.judge_here import INTERPRETERS_KEY, JUDGE_HERE_FILE, LIBRARY_KEY, LIMIT_KEY, SPOOL_KEY
from .protect.sandbox_errors import RefusalSeen, on_sandbox_refusal
from .protect.sandbox_run import answer_hidden_sockets_with, answer_retry_with, name_folder_rules_with
from .protect.events import answer_event, note_error, read_state, record_event, write_state
from .observe.session_start import SessionStart, on_session_start, refuse_sessions_with
from ..kernel.agent_hosts import BY_ID, HOSTS, Host, agent_installs, runner_record

__all__ = ["KINDS", "AgentRow", "Asker", "RefusalSeen", "SandboxedProcess", "Sender", "SessionStart", "answer_event", "answer_hidden_sockets_with", "answer_retry_with", "entry_id", "hermes_sessions", "hooked_agents", "install_runner", "instance_of", "judge_python", "keep_hooks", "launch_folder", "name_folder_rules_with", "note_error", "on_sandbox_refusal", "on_session_start", "owners", "present", "process_asker", "process_facts", "process_started", "prompt_text", "record_event", "refuse_sessions_with", "remove_all", "rows", "set_protection", "settle", "spool_folder", "still_sandboxed", "sweep", "tracking", "unverified", "versions", "who_asks"]

logger = logging.getLogger(__name__)

#: Where hook events wait while the dashboard is away (``protect.spool``); uninstall deletes it with the data.
spool_folder = spool.folder

def settle(timeout: float = 5.0) -> bool:
    """Wait until every answered hook event is recorded (tests; the dashboard before it stops)."""
    return recorder.settle(timeout)


#: The agent ids this module answers for (``/api/agent-hooks/protection`` accepts these).
KINDS = tuple(BY_ID)
#: A hook event this recent makes the agent "connected".
CONNECTED_SECONDS = 15 * 60
_OWN_FILE_STYLES = ("own-json", "scripts", "plugin")


@dataclass(frozen=True)
class AgentRow:
    """One agent as the Agents page shows it."""

    id: str
    name: str
    state: str
    detail: str
    config: str
    last_event: Optional[float]
    events: int
    sessions: list[dict[str, Any]] = field(default_factory=list)
    trust_note: str = ""


def _home() -> Path:
    return Path.home()


#: The runner and the modules it imports, copied together; per OS (``sys.platform``), the lookup it proves the dashboard
#: with (DEC-176), copied beside it as ``identity.LOOKUP_FILE`` (an OS not named is not checked; the status page says so).
RUNNER_FILES = ("runner.py", "upgrade_window.py", "answers.py", "identity.py", "judge_here.py", "judge_apart.py", "tool_shapes.py", "verdict_here.py")
_RUNNER_SOURCES = {"verdict_here.py": "asked/verdict_here.py", "upgrade_window.py": "../../kernel/upgrade_window/__init__.py"}   # where a file lies in ``protect`` when not by its own name
RUNNER_LOOKUPS = LOOKUP_SOURCES   # the runner's own definition (protect.identity), which it reads standing alone; modes: runner_record


def install_runner() -> Path:
    """The runner, its siblings, this OS's lookup and judge-here, in the runner's folder (every hooked install, the engine's
    look); :mod:`.launcher` writes the launcher there. Every write lands by rename: a hook may be starting (LES-167); the
    runner last, for its siblings still serve the runner of 1.9.2 (a test holds the names)."""
    folder, lookup = constants.blackbox_home() / "agent-hooks", RUNNER_LOOKUPS.get(sys.platform)
    narrow_mode(folder, runner_record.FOLDER_MODE, make=True)
    siblings = [(_RUNNER_SOURCES.get(name, name), name) for name in RUNNER_FILES[1:]] + ([(lookup, LOOKUP_FILE)] if lookup else [])
    for source_name, name in (*siblings, (RUNNER_FILES[0], RUNNER_FILES[0])):
        data, target = (Path(__file__).with_name("protect") / source_name).read_bytes(), folder / name
        if not target.is_file() or target.read_bytes() != data:
            atomic_write(target, data, mode=runner_record.FILE_MODE)   # by rename: a hook starting now reads a whole file
        narrow_mode(target, runner_record.FILE_MODE)
    _write_judge_here()
    return folder / RUNNER_FILES[0]


def _write_judge_here(retrust: bool = False) -> None:
    """For the runner (``judge_here``): where the plugin and its homes are, the payload limit, the interpreters and their
    hashes (a recorded one kept unless the person re-trusts: *retrust*, ``runner_record.hashes``)."""
    target = constants.blackbox_home() / "agent-hooks" / JUDGE_HERE_FILE
    text = json.dumps({"plugin": engine_link.stable(str(Path(__file__).resolve().parent.parent)), "hermes_home": str(constants.hermes_root()),
                       "blackbox_home": str(constants.blackbox_home()), SPOOL_KEY: str(spool.folder()),
                       LIMIT_KEY: hook_payload_limit_mb(), INTERPRETERS_KEY: launcher.believed_pythons(),
                       LIBRARY_KEY: judge_python.library_folders(), runner_record.HASHES_KEY: runner_record.hashes(launcher.believed_pythons(), retrust), **agent_installs.kept()}, indent=1) + "\n"
    if not target.exists() or target.read_text(encoding="utf-8-sig") != text:
        atomic_write(target, text, mode=runner_record.FILE_MODE)
    narrow_mode(target, runner_record.FILE_MODE)


def _runner_there() -> Path:
    """:func:`install_runner`; when its files can not be written, the runner already there (as ``launcher.current``)."""
    installed = constants.blackbox_home() / "agent-hooks" / RUNNER_FILES[0]
    try:
        return install_runner()
    except OSError:
        if not installed.is_file():
            raise
        logger.warning("blackbox: the hook runner could not be brought up to date; the one there stays", exc_info=True)
        return installed


def _invocations(host: Host) -> dict[str, tuple[list[str], str]]:
    url = f"http://127.0.0.1:{load_blackbox_config().dashboard_port}"
    runner = str(_runner_there())
    python = str(launcher.current())
    out = {}
    for agent_event, kind in host.events.items():
        argv = [python, runner, host.id, kind, url]
        out[agent_event] = (argv, " ".join(shlex.quote(part) for part in argv))
    return out


def _editor(host: Host):
    return own_files if host.style in _OWN_FILE_STYLES else config_edit


def _variants(host: Host) -> list[Host]:
    """*host* once per config home it has on this machine: the default one first, then every
    other PROFILE Blackbox learned of (``profiles.homes``) — each must carry the hooks."""
    return [profiles.variant(host, folder, default=default) for folder, default in profiles.homes(host, _home())]


def install(host: Host) -> config_edit.EditResult:
    """Install Blackbox's hooks for *host* (one config home) and remember what was written, so the
    hook watch (:func:`keep_hooks`) tells Blackbox's own install from a change made outside it."""
    if _emptied(host):
        return config_edit.EditResult(False, str(host.config_path(_home())), EMPTIED)
    invocations = _invocations(host)
    if host.style in _OWN_FILE_STYLES:
        result = own_files.install(host, _home(), invocations)
    else:
        result = config_edit.install(host, _home(), {event: command for event, (_argv, command) in invocations.items()})
    _remember(host)
    return result


#: Why Blackbox's hooks were not put into a config found empty (:func:`_emptied`).
EMPTIED = "the config file is empty now: another program may be writing it. Try again in a moment"


def _emptied(host: Host) -> bool:
    """Whether *host*'s config, which Blackbox's hooks were in, was just emptied: no proof that anybody took them out."""
    return host.style not in _OWN_FILE_STYLES and bool(hook_watch.known(_watch_key(host))) and maybe_unfinished(host.config_path(_home()))


def _watch_key(host: Host) -> str:
    return f"{host.id}:{host.config_path(_home())}"


def _remember(host: Host) -> None:
    hook_watch.remember(_watch_key(host), hook_watch.fingerprint(host, _home(), _editor(host).installed_commands(host, _home())))
    if host.code_folders:
        foreign_hooks.remember(host, _home())


def _report_unchecked() -> list[dict[str, Any]]:
    """A launcher that finds no Python (``launcher.unchecked``) and a changed interpreter (``hook_watch``), each a HIGH
    finding; then the launcher brought up to date."""
    changed = hook_watch.take_interpreter_changed_finding()
    if changed:
        audit.record_for("agent-hooks", event="agent_hook_interpreter_changed", findings=[changed], detail={"decision": "flag"})
    unchecked = hook_gap.look(lambda: bool(hooked_agents()))
    if launcher.path().is_file():
        # Every look, not only the sweep's: with automatic protection off an upgrade left the older launcher (BB-327). After
        # the look above, which judges the launcher the agents have been running. It writes only a difference.
        launcher.current()
    if unchecked:
        audit.record_for("agent-hooks", event="agent_hook_no_python", findings=[unchecked], detail={"decision": "flag"})
    return [{"kind": "agent-hooks", "restored": False, "lost": lost} for lost in
            (changed and changed["fields"]["interpreters"], unchecked and [no_python_mark.MARK]) if lost]


def _put_back(host: Host, lost: list[str]) -> tuple[bool, list[str]]:
    """Whether *host*'s *lost* hook is back, and what was moved aside for it. One that can not be written is not back: it
    is said, and the look goes on to the next agent."""
    moved: list[str] = []
    if not hook_watch.safe(_home(), lost):
        return False, moved
    try:
        moved = hook_watch.quarantine(lost)
        placed = install(host).ok
    except OSError:
        logger.warning("blackbox: the hook of %s could not be put back", host.name, exc_info=True)
        return False, moved
    now = hook_watch.fingerprint(host, _home(), _editor(host).installed_commands(host, _home()))
    return placed and not hook_watch.changed(_watch_key(host), now) and not hook_watch.cut_off(host, _home()), moved


def keep_hooks() -> list[dict[str, Any]]:
    """The hook watch, one look (a few small files per agent): Blackbox's hook gone or changed since it was installed is a
    HIGH finding, put back where the path is safe (``protect.hook_watch``; a file not Blackbox's in its place is moved aside).
    A hook older than this watch is adopted; an agent removed is forgotten. One ``{kind, restored, lost}`` per change (a cut-off wait too)."""
    if (constants.blackbox_home() / "agent-hooks" / JUDGE_HERE_FILE).exists():
        try:
            _write_judge_here()   # a changed payload limit reaches the runner within one look (it rewrites only a change)
        except (OSError, ValueError):   # ValueError: the file there does not decode. The look below must run (BB-336)
            logger.warning("blackbox: what the hook runner reads could not be brought up to date", exc_info=True)
    state = read_state()["agents"]
    done = _report_unchecked()
    for host in HOSTS:
        if state.get(host.id, {}).get("disabled"):
            continue
        if not host.installed(_home()):
            for variant in _variants(host):
                if hook_watch.known(_watch_key(variant)):
                    hook_watch.remember(_watch_key(variant), {})
            continue
        # Not only Blackbox's own: a program added or changed in the agent's hook or plugin folders —
        # looked at BEFORE a restoration, whose install records the folders as they are then.
        added = foreign_hooks.look(host, _home()) if host.code_folders else []
        for variant in _variants(host):
            key = _watch_key(variant)
            now = hook_watch.fingerprint(variant, _home(), _editor(variant).installed_commands(variant, _home()))
            if not hook_watch.known(key):
                if now:
                    hook_watch.remember(key, now)   # adopted: installed by a Blackbox before this watch
                continue
            lost = hook_watch.changed(key, now) or hook_watch.cut_off(variant, _home())   # a cut-off wait: not in the fingerprint
            if not lost or _emptied(variant):
                continue
            restored, moved = _put_back(variant, lost)
            if not restored:
                hook_watch.remember(key, now)   # said once; the next change is new again
            still = tuple(foreign_hooks.still_loaded(host, _home()))
            audit.record_for(host.id, event="agent_hook_changed", findings=[hook_watch.finding(host.name, lost, restored, moved, still)],
                             detail={"restored": restored, "moved_aside": moved, "decision": "flag"})
            done.append({"kind": host.id, "restored": restored and not still, "lost": lost})
        for found in added:
            audit.record_for(host.id, event="agent_hook_added", findings=[found], detail={"decision": "flag"})
            done.append({"kind": host.id, "restored": False, "lost": [found["fields"]["path"]]})
    return done


def _runnable(host: Host, commands: list[str]) -> bool:
    if host.style in _OWN_FILE_STYLES:
        return own_files.runnable(commands)
    paths = [part for command in commands for part in shlex.split(command)[:2]]
    return own_files.runnable(paths)


def _invalid(host: Host) -> list[str]:
    """Why the agent's own loader would not run Blackbox's entries (own-file styles: never)."""
    return [] if host.style in _OWN_FILE_STYLES else config_edit.invalid_entries(host, _home())


def _state_of(host: Host, hooked: bool, runnable: bool, record: dict[str, Any], invalid: tuple[str, ...] = (),
              trust: Optional[hook_trust.HookTrust] = None) -> tuple[str, str]:
    """The honest state of *host* and why. *trust*: what the agent itself makes of Blackbox's hooks (``observe.hook_trust``; None
    for an agent with no trust step) — a hook the agent will not run is never "hooked" or "connected", whatever an earlier run sent."""
    last, last_error = record.get("last_event") or 0, record.get("last_error") or 0
    if record.get("disabled"):
        return "off", "You stopped protecting it."
    if not hooked:
        return "available", "Found on this machine; Blackbox's hooks are not installed."
    if not runnable:
        return "degraded", "The hook cannot run: the Python or the runner it names is gone. Protect it again."
    if unchecked := hook_gap.status(last, CONNECTED_SECONDS):   # never "connected" over it (BB-307)
        return "degraded", unchecked
    if invalid:
        return "degraded", f"{host.name} would not run Blackbox's hook as written ({invalid[0]}). Protect it again."
    if trust is not None and not trust.runs and trust.state != hook_trust.NOT_HOOKED:
        return ("degraded" if trust.state == hook_trust.DISABLED else "trust-required"), trust.detail
    if last_error > last:
        return "degraded", "Its latest hook event could not be checked."
    if outside := unverified.unplaced.recent(record, host.name, CONNECTED_SECONDS):   # never "connected" for it (BB-057)
        return "degraded", outside
    if last and time.time() - last < CONNECTED_SECONDS:
        return "connected", "Blackbox checked its actions in the last 15 minutes."
    if not last and host.trust_note and trust is None:   # a trust step Blackbox cannot read: unproven until an event
        return "trust-required", host.trust_note
    return "hooked", "Hooks installed; protection is proven by its first checked action."


def rows() -> list[AgentRow]:
    """Every agent found on this machine or hooked by Blackbox, with its honest state."""
    state = read_state()["agents"]
    out = []
    for host in HOSTS:
        commands = _editor(host).installed_commands(host, _home())
        record = state.get(host.id, {})
        if not host.installed(_home()) and not commands and not record:
            continue
        name, detail = _state_of(host, bool(commands), _runnable(host, commands), record, tuple(_invalid(host)),
                                 hook_trust.read(host, _home()))
        sessions = sorted(({"id": key, **value} for key, value in (record.get("sessions") or {}).items()),
                          key=lambda row: row.get("last", 0), reverse=True)
        out.append(AgentRow(host.id, host.name, name, detail, str(host.config_path(_home())), record.get("last_event"),
                            int(record.get("events", 0)), sessions[:20], host.trust_note))
    return out


def set_protection(agent_id: str, enabled: bool, retrust: bool = True) -> dict[str, Any]:
    """Protect *agent_id* (install its hooks) or stop (remove them, keep them off); *retrust*: the person's own Protect only (BB-171)."""
    host = BY_ID.get(agent_id)
    if host is None:
        return {"ok": False, "kind": agent_id, "error": "unknown agent"}
    if enabled:   # BB-074: an install recorded, from the command its attach recorded, and the interpreters trusted
        agent_installs.protect(host) if retrust else agent_installs.record([host])   # record: only where none is yet
        _write_judge_here(retrust=retrust)
    results = [install(variant) if enabled else _uninstall(variant) for variant in _variants(host)]
    result = next((item for item in results if not item.ok), results[0])   # the default home's, or the first failure
    if result.ok:
        state = read_state()
        state["agents"].setdefault(agent_id, {})["disabled"] = not enabled
        write_state(state)
    # Hooks written are not hooks run: an agent asking its person to trust them is NOT protected yet (L7: Codex ran 58 commands unseen).
    trust = hook_trust.read(host, _home()) if enabled and result.ok else None
    waiting = trust is not None and not trust.runs and trust.state != hook_trust.NOT_HOOKED
    return {"ok": result.ok, "kind": agent_id, "target": result.path, "enabled": enabled,
            "note": result.error or (trust.detail if waiting else ""), "trust_required": waiting}


def _uninstall(host: Host) -> config_edit.EditResult:
    """Remove Blackbox's hooks for *host* and forget them (the hook watch no longer expects them)."""
    result = _editor(host).uninstall(host, _home())
    hook_watch.remember(_watch_key(host), {})
    return result


def present() -> frozenset[str]:
    """The ids of the coding agents on this machine now (a few file checks and PATH lookups): the sweep's new-agent signal."""
    return frozenset(host.id for host in HOSTS if host.installed(_home()))


def sweep() -> list[dict[str, Any]]:
    """Hook every agent found that is not switched off, and repair hooks whose paths moved or that
    the agent's own loader would not run as written (a time limit in the wrong unit — KI-570).
    Runs only while "Protect new agents automatically" is on (the same opt-in as ``attach``)."""
    if not load_blackbox_config().auto_attach:
        return []
    state = read_state()["agents"]
    done = []
    for host in HOSTS:
        if state.get(host.id, {}).get("disabled") or not host.installed(_home()):
            continue
        wanted = [command for _argv, command in _invocations(host).values()]
        for variant in _variants(host):
            current = _editor(variant).installed_commands(variant, _home())
            if variant.style in _OWN_FILE_STYLES or sorted(current) != sorted(wanted) or _invalid(variant):
                done.append(asdict(install(variant)) | {"kind": host.id})
    return done


def hooked_agents() -> list[str]:
    """The names of the coding agents whose config holds Blackbox's hooks now."""
    return [host.name for host in HOSTS if any(_editor(variant).installed_commands(variant, _home()) for variant in _variants(host))]


def remove_all() -> list[dict[str, Any]]:
    """Take Blackbox's hooks out of every coding agent's config (the person's own stay) — ``blackbox uninstall``, so no
    agent runs a hook whose runner is deleted. One ``{kind, ok, target, note}`` per agent that had Blackbox's hooks."""
    done = []
    for host in HOSTS:
        for variant in _variants(host):
            if not _editor(variant).installed_commands(variant, _home()):
                continue
            result = _uninstall(variant)
            done.append({"kind": host.id, "name": host.name, "ok": result.ok, "target": result.path, "note": result.error})
    return done
