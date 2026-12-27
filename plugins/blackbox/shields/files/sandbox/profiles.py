"""One Seatbelt profile per sandboxed agent, and one per project that has its own rules: the shared
policy (the person's items, Blackbox's own places, the startup places) with that agent's
permissions on top, the never-list last.

Each agent's launcher (and the Hermes agent's shells) start it in ITS profile, so allowing Docker
for Claude Code leaves Codex refused. ``agents.sb`` stays the everywhere profile (no agent rules):
what the card names and what an editor opened without its own rules runs in.

Projects: for every project folder a rule names (for this agent or for every agent), the agent
gets ``profiles/<agent>/<key>.sb`` and a line ``<canonical folder>\t<key>.sb`` in
``profiles/<agent>/projects.idx``. The launcher picks the LONGEST folder that holds the working
folder (``pwd -P``: the kernel's spelling, LES-105); no index or no match → the agent's own
profile. Everything here is in Blackbox's home, closed to writes inside the sandbox.

Usage::

    sync(places, ("claude-code", "hermes"), settings)   # profiles/claude-code.sb, profiles/claude-code/…
    render_signed(places, allowances)                   # profile text with its digest line
    known_digests("claude-code")                        # {digest: until when a launch could run it}
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import replace
import os
import time
import shutil
from pathlib import Path
from typing import Iterable

from ....kernel import protected_defaults
from ....kernel.bounded_files import atomic_write, read_small_text
from . import platform
from .layout import agent_profile, home, profile_path, profiles_dir, write_if_changed
from .permissions import Allowances, Mode, PermissionRequest, Rule, Scope, Settings, allowances
from .places import Places, canonical

#: How many hex digits of the profile's sha256 its digest line carries.
DIGEST_CHARS = 16
#: The most of a profile read back (its digest line).
MAX_PROFILE_BYTES = 1024 * 1024
#: The index of an agent's project profiles: ``<canonical folder>\t<file>`` per line.
INDEX = platform.PROJECT_INDEX
#: The profiles Blackbox replaced, newest last (``[agent, digest, when]``), in its own folder, closed to sandboxed agents;
#: and how many are kept.
REPLACED, MAX_REPLACED = "replaced-profiles.json", 256
logger = logging.getLogger(__name__)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:DIGEST_CHARS]


def read_profile(path: str) -> str:
    """A rendered profile's text ("" when unreadable), at most :data:`MAX_PROFILE_BYTES`."""
    return read_small_text(path, MAX_PROFILE_BYTES) or ""


def digest_of(path: str) -> str:
    """The digest a rendered profile's second line carries ("" when unreadable or none)."""
    text = read_profile(path)
    lines = text.splitlines()
    marker = lines[1].rsplit("sha256:", 1) if len(lines) > 1 else []
    return marker[1].strip() if len(marker) == 2 else ""


def digests_for(agent: str) -> frozenset[str]:
    """Every profile digest Blackbox rendered that *agent*'s launcher may run (the session-start check's *digests*):
    its own profile and the shared policy, its project profiles, and each one's allow-once and per-run copy."""
    own = agent_profile(agent).name[: -len(platform.PROFILE_SUFFIX)]
    files = [(profile_path(), "")]
    if profiles_dir().is_dir():
        files += [(entry, agent) for entry in profiles_dir().iterdir() if entry.is_file() and _of_agent(entry.name, own)]
    if projects_dir(agent).is_dir():
        files += [(entry, agent) for entry in projects_dir(agent).iterdir() if entry.is_file() and entry.name != INDEX]
    return frozenset(found for path, owner in files if (found := verified_digest(str(path), owner)))


def known_digests(agent: str) -> dict[str, float]:
    """:func:`digests_for` *agent* and the ones Blackbox replaced since, each with until when a launch could run it (no end
    for one on disk now). WHY (BB-399): a profile is rewritten whenever what it holds changes, an agent's own first run
    included, and an agent started just before keeps running, sandboxed, on the replaced one."""
    ended = {digest: when for owner, digest, when in _replaced() if owner in ("", agent)}
    return {**ended, **dict.fromkeys(digests_for(agent), float("inf"))}


def _replaced() -> list[tuple[str, str, float]]:
    """The replaced profiles remembered; a row that can not be read is left out."""
    try:
        rows = json.loads(read_small_text(str(home() / REPLACED), MAX_PROFILE_BYTES) or "[]")
    except ValueError:
        return []
    return [(row[0], row[1], float(row[2])) for row in (rows if isinstance(rows, list) else [])
            if isinstance(row, list) and [type(each) for each in row[:2]] == [str, str] and len(row) == 3 and type(row[2]) in (int, float)]


def _remember(paths: Iterable[Path], agent: str) -> None:
    """Notes that the profiles at *paths*, *agent*'s ("" for the shared policy), are replaced or removed now. Only a text
    Blackbox rendered is noted (:func:`verified_digest`). Called before the change, so no check falls in between."""
    ended = [digest for path in paths if (digest := verified_digest(str(path), agent))]
    if not ended:
        return
    kept = [row for row in _replaced() if (row[0], row[1]) not in {(agent, digest) for digest in ended}]
    try:
        atomic_write(home() / REPLACED, json.dumps([*kept, *((agent, digest, time.time()) for digest in ended)][-MAX_REPLACED:]), mode=0o600)
    except OSError as error:   # the new profile matters more than this note
        logger.warning("blackbox: a replaced sandbox profile could not be noted (%s): an agent running on it may read as outside", error)


def write(path: Path, text: str, agent: str = "") -> None:
    """Writes the profile *text* at *path* when it changed, noting the one it replaces (:func:`known_digests`)."""
    if read_profile(str(path)) != text:
        _remember((path,), agent)
    write_if_changed(path, text, 0o644)


def verified_digest(path: str, agent: str = "") -> str:
    """The digest of the profile at *path*, recomputed from its text as :func:`render_signed` made it (the text without
    its digest marker, named for *agent*); "" when it does not match the marker the file carries (security review K6:
    a profile changed after Blackbox wrote it, or a forged marker, names no launch)."""
    text = read_profile(path)
    marked = digest_of(path)
    if not marked:
        return ""
    lines = text.split("\n")
    if len(lines) < 2 or not lines[1].endswith(f" sha256:{marked}"):
        return ""
    lines[1] = lines[1][: -len(f" sha256:{marked}")].rstrip()
    unsigned = "\n".join(lines)
    return marked if digest(f"agent {agent}" + chr(10) + unsigned if agent else unsigned) == marked else ""


def _of_agent(name: str, own: str) -> bool:
    """True for *own*'s profile file names: ``<own>.sb``, its allow-once copy, a per-run copy (``<own><run><pid>.sb``)."""
    suffix, once, run = platform.PROFILE_SUFFIX, platform.ONCE_SUFFIX, platform.RUN_INFIX
    return name in (own + suffix, own + once) or (name.startswith(own + run) and name.endswith(suffix)
                                                   and name[len(own + run): -len(suffix)].isdigit())


def render_signed(places: Places, allowed: Allowances = Allowances(), agent: str = "") -> str:
    """The profile text for *places* and *allowed*, its digest line naming the text without it —
    and *agent*, when it is one agent's profile: two agents on the same settings render the same
    text, and the digest is what names an agent's launches (Linux's cgroup scopes; review: grouped
    by text alone, Claude Code's dev server answered Codex). While the ``dev-tokens``
    permission is allowed for this profile, the developer token files are left open in it (every OS's renderer
    reads the same *places*); the hooks still refuse an agent's own read of them."""
    if protected_defaults.DEV_TOKENS in allowed.lifted:
        tokens = {canonical(os.path.expanduser(f"~/{name}")) for name in protected_defaults.DEV_CREDENTIALS}
        places = replace(places, denied_files=tuple(path for path in places.denied_files if path not in tokens))
    text = platform.render(places, allowances=allowed)
    return _signed(text, digest(f"agent {agent}" + chr(10) + text if agent else text))


def _signed(text: str, marker: str) -> str:
    """*text* with its digest *marker* at the end of its second line, where :func:`verified_digest` takes it off again.
    WHY not a second render: the helper's plan poll renders every profile every 2 s, and on a 2-CPU machine the
    second one was part of what kept the agents' hook checks waiting (BB-324)."""
    lines = text.split("\n", 2)
    if len(lines) < 3:   # no sandbox on this system: an empty text carries no digest
        return text
    return f"{lines[0]}\n{lines[1]} sha256:{marker}\n{lines[2]}"


def projects_dir(agent: str) -> Path:
    """Where *agent*'s project profiles and their index live (the profile's name without suffix)."""
    return profiles_dir() / agent


def projects_for(settings: Settings, agent: str) -> tuple[str, ...]:
    """The canonical project folders a rule names for *agent* (or for every agent)."""
    named = [each.scope for each in (*settings.rules, *settings.folders) if each.scope.project and each.scope.agent in ("", agent)]
    return tuple(dict.fromkeys(os.path.realpath(scope.project_path()) for scope in named))


def project_file(folder: str) -> str:
    """The file name of the project profile for canonical *folder*."""
    return f"{digest(folder)}{platform.PROFILE_SUFFIX}"


def _transient(entry: Path, now: float) -> bool:
    """True for an allow-once profile still waiting (younger than ``ONCE_MINUTES``) or one a running
    launch took (its pid alive): kept by sync; an expired or orphaned one is not."""
    name = entry.name
    if name.endswith(platform.ONCE_SUFFIX):
        return now - entry.stat().st_mtime < platform.ONCE_MINUTES * 60
    if platform.RUN_INFIX in name:
        pid = name.rsplit(platform.RUN_INFIX, 1)[1][: -len(platform.PROFILE_SUFFIX)]
        return pid.isdigit() and _alive(int(pid))
    return False


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)   # windows-footgun: ok (signal 0 only asks whether the process exists)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def write_once(places: Places, request: PermissionRequest, settings: Settings) -> Path:
    """Allow once, for a profile's permission: the profile the agent's next launch in the request's
    project would pick, with that permission allowed, written beside it as ``…once.sb``. The
    launch that takes it runs in it; every later one is back to the rule (``launchers.pick_profile``)."""
    scope = Scope(agent=request.agent, project=request.project)
    granted = replace(settings, rules=settings.rules + (Rule(request.permission, Mode.ALLOW, scope),))
    folder = os.path.realpath(scope.project_path()) if request.project else ""
    if folder and folder in projects_for(settings, request.agent):
        target = projects_dir(request.agent) / project_file(folder)
    else:
        target = agent_profile(request.agent)   # no profile of its own for that project: the agent's next launch
    once = target.with_name(target.name[: -len(platform.PROFILE_SUFFIX)] + platform.ONCE_SUFFIX)
    write_if_changed(once, render_signed(places, allowances(granted, request.agent, folder), request.agent), 0o644)
    return once


def _sync_projects(places: Places, agent: str, settings: Settings) -> None:
    folder, projects = projects_dir(agent), projects_for(settings, agent)
    if not projects:
        _remember(folder.glob("*" + platform.PROFILE_SUFFIX), agent)
        shutil.rmtree(folder, ignore_errors=True)
        return
    wanted = {project_file(project) for project in projects} | {INDEX}
    for project in projects:
        write(folder / project_file(project), render_signed(places, allowances(settings, agent, project), agent), agent)
    write_if_changed(folder / INDEX, "".join(f"{project}\t{project_file(project)}\n" for project in projects), 0o644)
    now = time.time()
    for entry in folder.iterdir():
        if entry.is_file() and entry.name not in wanted and not _transient(entry, now):
            _remember((entry,), agent)
            entry.unlink()


def sync(places: Places, agents: tuple[str, ...], settings: Settings) -> None:
    """Writes each of *agents*' own profile and project profiles (only what changed) and removes
    every other agent's."""
    for agent in agents:
        write(agent_profile(agent), render_signed(places, allowances(settings, agent), agent), agent)
        _sync_projects(places, agent, settings)
    folder = profiles_dir()
    if not folder.is_dir():
        return
    keep, now = {agent_profile(agent).name for agent in agents} | set(agents), time.time()
    for entry in folder.iterdir():
        if entry.name in keep or (entry.is_file() and _transient(entry, now)):
            continue
        if entry.is_dir():
            _remember(entry.glob("*" + platform.PROFILE_SUFFIX), entry.name)
            shutil.rmtree(entry, ignore_errors=True)
        elif entry.suffix == platform.PROFILE_SUFFIX:
            _remember((entry,), entry.name.split(".", 1)[0])
            entry.unlink()


#: The most profiles whose network rules one watch plan carries.
MAX_NETWORK_RULES = 256


def network_rules() -> list[dict[str, object]]:
    """Every rendered profile's per-agent network rules for the root helper (the watch plan's
    ``agents``; Linux only — ``platform.network_rules`` answers None where the sandbox refuses
    them itself), one per digest, at most :data:`MAX_NETWORK_RULES`."""
    folder = profiles_dir()
    paths = [profile_path(), *(sorted(folder.rglob("*" + platform.PROFILE_SUFFIX)) if folder.is_dir() else [])]
    found: dict[str, dict[str, object]] = {}
    for path in paths[:MAX_NETWORK_RULES]:
        rules = platform.network_rules(read_small_text(str(path), MAX_PROFILE_BYTES) or "")
        if rules is not None:
            found.setdefault(rules.digest, rules.plan())
    return list(found.values())


def clear() -> None:
    """Removes every agent's own profile (no agent is sandboxed)."""
    sync(Places((), (), (), (), (), ""), (), Settings())


__all__ = [
    "DIGEST_CHARS",
    "INDEX",
    "clear",
    "digest",
    "digest_of",
    "digests_for",
    "known_digests",
    "network_rules",
    "project_file",
    "projects_dir",
    "projects_for",
    "read_profile",
    "render_signed",
    "sync",
    "verified_digest",
    "write",
    "write_once",
]
