"""Which Blackbox code a running process loaded, and whether the code on disk is still that code (BB-112).

A process keeps the code it imported: after an upgrade writes new files, a dashboard or a store read front that is
not restarted keeps running the OLD protection while the person believes they upgraded (live run 2026-12-21: an
in-place upgrade to 1.9.1 left 1.9.0's dashboard running, with no PATH-block beat, no link report and no history).
So every long-running Blackbox service :func:`remember` s the code it started with and :func:`watch` es it: once the
code on disk differs and has stayed so for one more look (an upgrade still writing is never caught half-way), a
service a Blackbox launchd job or systemd unit runs is told to end cleanly, and its supervisor starts the new code;
one started by hand only says so (a WARNING), never ends itself, since nothing would start it again. The dashboard
reports both fingerprints (``GET /api/protection/running-code``) and the installer checks them after an upgrade.

The fingerprint is the plugin's code files (``.py`` and ``plugin.yaml``) by path, size and modification time: a stat
of each, never a read, so a look costs milliseconds; a copy, a checkout or an installer's write changes it.

Pattern: **Observer** (the watch calls its *on_stale* once).

Usage::

    remember()                                    # at the service's start, before it serves
    watch(stopping.set, stopping)                 # a daemon thread; on_stale runs once when the code changed
    running()                                     # RunningCode(version, loaded, on_disk, current)
    under_blackbox_service()                      # True when a Blackbox launchd job / systemd unit runs this process
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .. import constants
from ..bounded_files import file_lock, read_json_object, write_json_object

logger = logging.getLogger(__name__)

#: The plugin folder whose code the fingerprint covers (this file is kernel/code_identity/__init__.py).
PLUGIN_ROOT = Path(__file__).resolve().parents[2]
#: The files that are code: what a process imports or reads as its definition.
CODE_SUFFIXES = (".py",)
CODE_NAMES = frozenset({"plugin.yaml"})
#: Folders that are never the running code (caches, tests, build output, dependencies).
SKIPPED_FOLDERS = frozenset({"__pycache__", "tests", "node_modules", "target", ".git", ".pytest_cache"})
#: The most files one fingerprint stats (bounded: a stray tree under the plugin can not make a look slow).
MAX_FILES = 20000
#: How often a service looks (the next look confirms a change: a restart comes within two looks).
CHECK_SECONDS = 5.0
#: How many times a service restarts for new code in an hour (security review Q2: whoever can write the plugin folder
#: must not keep a service restarting); past it the service says so and keeps running, the installer's check still
#: holds an upgrade to the code it installed.
MAX_RESTARTS_PER_HOUR = 3
RESTARTS_FILE = "code-restarts.json"
#: How long a restart waits for another service's count to be written before it does not restart this time.
RESTARTS_LOCK_SECONDS = 5.0
#: launchd sets XPC_SERVICE_NAME to the job's label; Blackbox's jobs are labelled with this prefix.
LAUNCHD_LABEL_PREFIX = "ai.umanitek.blackbox"
#: systemd puts a unit's processes in a cgroup named after it: Blackbox's units are ``blackbox-*.service``.
CGROUP_FILE = "/proc/self/cgroup"


def fingerprint(root: Path = PLUGIN_ROOT) -> str:
    """The code under *root* as a short hex digest of every code file's relative path, size and modification time;
    "" when *root* can not be read."""
    entries: list[str] = []
    try:
        for folder, folders, files in os.walk(root):
            folders[:] = sorted(name for name in folders if name not in SKIPPED_FOLDERS)
            for name in sorted(files):
                if not (name.endswith(CODE_SUFFIXES) or name in CODE_NAMES):
                    continue
                path = os.path.join(folder, name)
                try:
                    facts = os.stat(path)
                except OSError:
                    continue   # gone between the listing and the stat: the next look sees it
                entries.append(f"{os.path.relpath(path, root)}\0{facts.st_size}\0{facts.st_mtime_ns}")
                if len(entries) >= MAX_FILES:
                    break
            if len(entries) >= MAX_FILES:
                break
    except OSError:
        return ""
    return hashlib.sha256("\n".join(entries).encode("utf-8", "surrogateescape")).hexdigest()[:16] if entries else ""


_loaded: dict[Path, str] = {}
_lock = threading.Lock()


def remember(root: Path = PLUGIN_ROOT) -> str:
    """The fingerprint of the code this process started with, taken at the first call (call it at the start)."""
    with _lock:
        if root not in _loaded:
            _loaded[root] = fingerprint(root)
        return _loaded[root]


@dataclass(frozen=True)
class RunningCode:
    """What a process runs: Blackbox's *version*, the fingerprint it *loaded*, the one *on_disk* now, and whether
    they are the same (*current*; False when either could not be read)."""

    version: str
    loaded: str
    on_disk: str
    current: bool


def running(root: Path = PLUGIN_ROOT) -> RunningCode:
    """This process's :class:`RunningCode`."""
    loaded, on_disk = remember(root), fingerprint(root)
    return RunningCode(constants.__version__, loaded, on_disk, bool(loaded) and loaded == on_disk)


def under_blackbox_service(environ: Optional[dict[str, str]] = None, cgroup_file: str = CGROUP_FILE) -> bool:
    """True when a Blackbox launchd job or systemd unit runs this process, so ending it starts it again with the new
    code (launchd ``KeepAlive``, systemd ``Restart=always``); False for a process started by hand."""
    label = (environ if environ is not None else os.environ).get("XPC_SERVICE_NAME", "")
    if label.startswith(LAUNCHD_LABEL_PREFIX):
        return True
    try:
        with open(cgroup_file, encoding="utf-8-sig") as handle:
            groups = handle.read(64 * 1024)
    except OSError:
        return False
    return any(line.rsplit("/", 1)[-1].startswith("blackbox-") and line.endswith(".service") for line in groups.splitlines())


def watch(on_stale: Callable[[], None], stopping: threading.Event, *, name: str = "this service",
          root: Path = PLUGIN_ROOT, every: float = CHECK_SECONDS) -> threading.Thread:
    """Starts a daemon thread that looks every *every* seconds until *stopping* is set: once the code on disk differs
    from what this process loaded on two looks in a row with the same new fingerprint, *on_stale* runs once (under a
    Blackbox service: end cleanly; by hand: it is said). Answers the thread."""
    started_with = remember(root)

    def look() -> None:
        seen = ""
        while not stopping.wait(every):
            now = fingerprint(root)
            if not now or now == started_with:
                seen = ""
                continue
            if now != seen:
                seen = now   # changed: confirmed at the next look, when an upgrade has finished writing
                continue
            logger.warning("blackbox: %s runs code older than the code installed (%s, now %s)", name, started_with, now)
            on_stale()
            return

    thread = threading.Thread(target=look, name="blackbox-code-identity", daemon=True)   # health: allow HX012 -- stats files only, no profile scope
    thread.start()
    return thread


def may_restart(name: str) -> bool:
    """Whether service *name* may restart for new code now (at most :data:`MAX_RESTARTS_PER_HOUR` an hour), counting
    this restart when it may. The count lives in Blackbox's home, which agents may not write. WHY the lock: the
    services read, change and write one file, and two restarting together dropped each other's stamps (review)."""
    path = constants.blackbox_home() / RESTARTS_FILE
    try:
        with file_lock(path.with_name(RESTARTS_FILE + ".lock"), timeout_s=RESTARTS_LOCK_SECONDS) as held:
            if not held:
                return False   # not counted, so not restarted: the cap never gives way to a busy lock
            now, seen = time.time(), read_json_object(path) or {}
            recent = [stamp for stamp in seen.get(name, ()) if isinstance(stamp, (int, float)) and now - stamp < 3600]
            if len(recent) >= MAX_RESTARTS_PER_HOUR:
                return False
            write_json_object(path, {**seen, name: [*recent, now]}, what="the services' restarts for new code", mode=0o600)
            return True
    except OSError:
        logger.warning("blackbox: the restarts for new code could not be counted; this one is skipped", exc_info=True)
        return False


def restart_when_stale(stop: Callable[[], None], stopping: threading.Event, *, name: str, root: Path = PLUGIN_ROOT,
                       every: float = CHECK_SECONDS) -> threading.Thread:
    """The watch every Blackbox service runs: under a Blackbox service *stop* is called (it ends cleanly and the
    supervisor starts the new code); started by hand, a WARNING says to restart it, and it goes on."""
    def stale() -> None:
        if under_blackbox_service() and may_restart(name):
            logger.warning("blackbox: %s restarts so the installed code runs", name)
            stop()
        elif under_blackbox_service():
            logger.warning("blackbox: %s restarted %d times this hour for new code; it runs its old code until it is "
                           "restarted", name, MAX_RESTARTS_PER_HOUR)
        else:
            logger.warning("blackbox: %s was started by hand and runs old code: restart it", name)
    return watch(stale, stopping, name=name, root=root, every=every)


__all__ = ["CHECK_SECONDS", "MAX_RESTARTS_PER_HOUR", "PLUGIN_ROOT", "RunningCode", "fingerprint", "may_restart", "remember", "restart_when_stale", "running",
           "under_blackbox_service", "watch"]
