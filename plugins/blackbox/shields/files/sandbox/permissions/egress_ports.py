"""Each sandboxed agent's own port on the helper's internet proxy (DEC-142, DEC-157).

An agent whose ``internet`` permission is blocked reaches the internet only through one port on
127.0.0.1, its own: the root helper serves a proxy there with that agent's rules. The ports come
from one named range the helper holds whole from its start (so no other program can take a port
before an agent needs it); each agent keeps the port it was first given, stored in Blackbox's own
sandbox folder, so a changed agent list never moves a running agent onto another agent's rules.

Usage::

    egress_ports.port_for("codex")      # 47800 the first time and every time after; 0 when full
    egress_ports.assigned()             # {"codex": 47800, ...}
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
from typing import Callable, Iterator

from .....kernel import constants
from .....kernel.bounded_files import atomic_write, file_lock, read_small_text

#: The first port of the range, and how many ports it holds. The macOS helper binds exactly this
#: range (helper/src/platform/macos/egress_ports.rs FIRST_PORT / PORT_COUNT): change both together.
FIRST_PORT = 47800
PORT_COUNT = 64
#: The most bytes the store may hold (64 short names and numbers fit many times over).
MAX_STORE_BYTES = 16 * 1024
#: The most bytes one port's live record may hold (process ids, one per line; each sync keeps only
#: the running ones). A record past it can not be read and counts as in use (fail safe).
MAX_LIVE_BYTES = 4 * 1024
#: The folder, in Blackbox's sandbox folder, of the launcher's live records (:func:`live_dir`);
#: the macOS launcher finds it beside the profiles it starts from.
LIVE_FOLDER = "egress-live"
#: How long an assignment or a release waits for the store's lock. WHY a bound: the lock file is
#: readable inside the sandbox, and flock takes a read-only handle, so an agent could hold it forever;
#: past this the caller fails safe (no new port: the agent's internet is closed; nothing freed).
LOCK_SECONDS = 2.0


def _store() -> Path:
    return constants.blackbox_home() / "sandbox" / "egress-ports.json"


def live_dir() -> Path:
    """Where the launcher records, per port, the process id of each agent it started on it
    (``<port>``, one id per line): an exec keeps the launcher's id, so it is the agent's. In
    Blackbox's own folder, which no sandboxed agent may write."""
    return constants.blackbox_home() / "sandbox" / LIVE_FOLDER


@contextlib.contextmanager
def _one_writer() -> Iterator[bool]:
    """One reader-and-writer of the store at a time across processes (the dashboard's watch plan and
    a sync can assign at once): without it both could take the same free port (G17.1). Yields
    whether the lock is held within :data:`LOCK_SECONDS`."""
    with file_lock(_store().with_suffix(".lock"), timeout_s=LOCK_SECONDS) as held:
        yield held


def _live_ids(port: int) -> list[int] | None:
    """The ids recorded for *port*; None when the record is there but can not be read (in use)."""
    record = live_dir() / str(port)
    if not record.exists():
        return []
    text = read_small_text(str(record), MAX_LIVE_BYTES)
    return None if text is None else [int(word) for word in text.split() if word.isdigit()]


def live() -> dict[str, list[int] | None]:
    """The process ids the launcher recorded for each agent with a port (some may have ended); None for an agent whose
    record can not be read."""
    return {agent: _live_ids(port) for agent, port in assigned().items()}


def in_range(port: object) -> bool:
    """True when *port* is one of the range's ports (an int, not a bool)."""
    return isinstance(port, int) and not isinstance(port, bool) and FIRST_PORT <= port < FIRST_PORT + PORT_COUNT


def assigned() -> dict[str, int]:
    """Every agent's stored port. An entry that is not an agent name with a port of the range is
    dropped (read entry by entry: one bad entry never empties the store); a second agent on a port
    already taken loses it."""
    try:
        raw = json.loads(read_small_text(str(_store()), MAX_STORE_BYTES) or "{}")
    except ValueError:
        raw = {}
    kept: dict[str, int] = {}
    for agent, port in (raw.items() if isinstance(raw, dict) else ()):
        if isinstance(agent, str) and agent and in_range(port) and port not in kept.values():
            kept[agent] = port
    return kept


def ports() -> range:
    """Every port of the range (each sandboxed profile refuses listening on all of them, BB-047)."""
    return range(FIRST_PORT, FIRST_PORT + PORT_COUNT)


def running(ids: list[int]) -> set[int]:
    """Which of *ids* still run, as a process or as a process group (an agent's children keep its
    group, and its profile). Signal 0 only asks; "not permitted" means it exists. A reused id reads
    as running, which only keeps a port reserved (fail safe). Where there are no process groups
    (Windows, which has no proxy range) every id reads as running."""
    if not hasattr(os, "killpg"):
        return set(ids)
    found: set[int] = set()
    for each in ids:
        for probe in (os.kill, os.killpg):   # windows-footgun: ok (gated by the hasattr above)
            try:
                probe(each, 0)   # windows-footgun: ok (signal 0 asks only; POSIX branch)
            except ProcessLookupError:
                continue
            except PermissionError:
                pass
            found.add(each)
            break
    return found


def release(keep: tuple[str, ...], alive: Callable[[list[int]], set[int]] = running) -> None:
    """Frees the port of every stored agent not in *keep* (the agents still sandboxed: the others'
    profiles go in the same sync), so a range filled by agents since unchosen empties again (BB-048)
    — but never while an agent the launcher started on that port still runs: its profile, fixed at
    its start, still names the port, and a new agent's rules there would apply to it (G17.1).
    *alive*: which of the given process ids still run (:func:`running`). A live record that can not
    be read keeps its port. Writes the store only when something was freed, and a record only when
    some of its ids stopped."""
    with _one_writer() as held:
        if not held:
            return   # could not tell who else writes: free nothing
        stored = assigned()
        live = {port: _live_ids(port) for port in stored.values()}
        still = {port: alive(ids) if ids else set() for port, ids in live.items() if ids is not None}
        kept = {agent: port for agent, port in stored.items() if agent in keep or live[port] is None or still[port]}
        if kept != stored:
            atomic_write(_store(), json.dumps(kept, sort_keys=True), mode=0o600)
        for port, ids in live.items():   # a record keeps only its running ids, and goes with its port
            record = live_dir() / str(port)
            if port not in kept.values():
                record.unlink(missing_ok=True)
            elif ids is not None and set(ids) != still[port]:
                atomic_write(record, "".join(f"{each}\n" for each in sorted(still[port])), mode=0o600)


def port_for(agent: str) -> int:
    """*agent*'s port: the stored one, else the lowest free port of the range, stored now; 0 when
    every port is taken (the caller then closes the agent's internet: ``Allowances.internet_closed``)."""
    stored = assigned()
    if agent in stored:
        return stored[agent]
    with _one_writer() as held:
        if not held:
            return 0   # could not take the store: no port, so the caller closes the agent's internet
        stored = assigned()   # read again under the lock: another process may have just assigned
        if agent in stored:
            return stored[agent]
        free = next((port for port in ports() if port not in stored.values()), 0)
        if free:
            stored[agent] = free
            atomic_write(_store(), json.dumps(stored, sort_keys=True), mode=0o600)
        return free


__all__ = ["FIRST_PORT", "LIVE_FOLDER", "LOCK_SECONDS", "MAX_LIVE_BYTES", "PORT_COUNT", "assigned", "in_range", "live", "live_dir", "port_for", "ports", "release", "running"]
