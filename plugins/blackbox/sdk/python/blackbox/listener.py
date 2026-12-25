"""Whether what listens on the engine's port is the engine: the listener proof, for an agent connection (it holds no
key, so it can not ask for the signed nonce an owner connection checks). The Python twin of the TypeScript client's
``src/listener.ts``; the conformance suite's ``listener_proof`` holds both to the same answers.

Usage::

    import blackbox
    proof = blackbox.prove_listener(9700, home)   # "proven" | "not-ours" | "could-not-tell" | "unchecked"
    if proof != "proven":
        ...   # do not take the listener's answer: this program's own checks decide

"proven": the one process listening on the port is the one the engine recorded in its home (``engine.json``: its pid),
and it started no later than the record was written (a reused pid never passes). "not-ours": another process holds the
port. "could-not-tell": no record, no listener found, two owners, another user's listener, or on macOS no lookup to
ask in that home. "unchecked": only on an OS with no lookup at all (Windows). WHY a Mac with no lookup can not tell,
never "unchecked" (security finding U4): the lookup lives in Blackbox's home, and a proof that turned "unchecked" when
it was missing was trusted by its callers, so its absence downgraded the proof to none. The OS code is in
``platform/``: Linux reads /proc; macOS asks the hook runner's own lookup.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Callable, Literal, Mapping, NamedTuple, Optional, Sequence

from . import discovery, errors
from .platform import for_platform

ListenerProof = Literal["proven", "not-ours", "could-not-tell", "unchecked"]
#: Where the client connects to the engine (``transport.Transport``'s host): the default *host* of a proof.
LOOPBACK = "127.0.0.1"
#: How much later than its record the listener may have started (the record is written right after the bind).
RECORDED_SLACK_SECONDS = 2
#: How long a macOS proof is kept (each one starts a Python process, ~50 ms): re-proved after it, or sooner when the
#: record names another listener or that process is gone. A failed proof is never kept.
PROOF_TTL_SECONDS = 30.0
#: The dashboard's own record of its process, beside the hook runner (``dashboard.command.DASHBOARD_RECORD_FILE``).
DASHBOARD_RECORD = "dashboard.json"
#: The OSes this proof can check; any other answers "unchecked".
CHECKED_PLATFORMS = ("linux", "darwin")
_kept: dict[tuple[str, int], tuple[int, Optional[int], float]] = {}
_kept_lock = threading.Lock()


@dataclass(frozen=True)
class _Recorded:
    """What names the listener on a port, and the start to hold it to: the engine's record (``engine_start``, unix
    seconds: the listener started no later), or from an engine that writes none (1.9.x) the dashboard's own record
    (``dashboard_start`` in this OS's own units, equal; None when it keeps none). ``listeners``: the ``(inode,
    cookie)`` of the dashboard's own listening sockets where its record carries them (Linux), else None. ``where``:
    their bound addresses and whether any allows SO_REUSEPORT, where the record says (a dashboard from 1.10 on), else
    None."""

    home: Path
    pid: int
    engine_start: Optional[int]
    dashboard_start: Optional[int]
    listeners: Optional[frozenset[tuple[int, int]]] = None
    where: Optional[_Where] = None


class _Where(NamedTuple):
    """Where the dashboard's recorded sockets listen: their bound addresses, and whether any lets another socket listen
    on the same address and port (SO_REUSEPORT). The hook runner's ``identity.Where``."""

    addresses: frozenset[str]
    reuse_port: bool


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)   # windows-footgun: ok — signal 0 sends nothing on macOS, the only OS this is reached on
    except OSError:
        return False
    return True


def _homes_for(home: Optional[Path], environ: Mapping[str, str]) -> Sequence[Path]:
    if home is not None:
        return [Path(home)]
    first = discovery.home_from(None, environ)
    return [*([first] if first is not None else []), *discovery.expected_homes(environ)]


def _dashboard_record(home: Path, port: int) -> Optional[_Recorded]:
    try:
        with open(home / "agent-hooks" / DASHBOARD_RECORD, "rb") as handle:
            row = json.loads(handle.read(4096).decode("utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(row, dict) or row.get("port") != port or type(row.get("pid")) is not int:
        return None
    start = row.get("start")
    marks = row.get("listeners")
    return _Recorded(home, row["pid"], None, start if type(start) is int else None, _listeners(marks), _where_of(marks))


def _listeners(marks: object) -> Optional[frozenset[tuple[int, int]]]:
    """The recorded ``[{"inode", "cookie"}, ...]`` as a set; None when there are none or one is not that shape (no
    marks to prove by: the pid path decides, as the hook runner does)."""
    if not isinstance(marks, list) or not marks:
        return None
    found = {(mark.get("inode"), mark.get("cookie")) for mark in marks if isinstance(mark, dict)}
    whole = len(found) == len(marks) and all(type(inode) is int and type(cookie) is int for inode, cookie in found)
    return frozenset(found) if whole else None


def _where_of(marks: object) -> Optional[_Where]:
    """The recorded sockets' :class:`_Where`; None when any mark lacks its address or reuse_port (an older record: the
    exact-set rule decides)."""
    if not isinstance(marks, list) or not marks or not all(
            isinstance(mark, dict) and isinstance(mark.get("address"), str) and "reuse_port" in mark for mark in marks):
        return None
    return _Where(frozenset(mark["address"] for mark in marks), any(bool(mark["reuse_port"]) for mark in marks))


def _record_for(port: int, home: Optional[Path], environ: Mapping[str, str]) -> Optional[_Recorded]:
    """The record for *port*: in *home* when given, else in the homes discovery expects — an engine record first in
    every home, then a dashboard record."""
    homes = _homes_for(home, environ)
    for candidate in homes:
        try:
            record = discovery.read_record(candidate)
        except errors.EngineNotRunning:
            continue
        if record.port == port:
            # The marks of the engine's own dashboard record only: the same home, port and pid (the one process writes
            # both, its dashboard record first, once it holds the port).
            dashboard = _dashboard_record(candidate, port)
            own = dashboard is not None and dashboard.pid == record.pid
            return _Recorded(candidate, record.pid, record.started_at, None, dashboard.listeners if own else None,
                             dashboard.where if own else None)
    return next((found for found in (_dashboard_record(each, port) for each in homes) if found is not None), None)


def _start_holds(record: _Recorded, unix_start: Optional[float], os_start: Optional[int]) -> ListenerProof:
    if record.engine_start is not None:
        if unix_start is None:
            return "could-not-tell"
        return "proven" if unix_start <= record.engine_start + RECORDED_SLACK_SECONDS else "not-ours"
    if record.dashboard_start is None:
        return "proven"   # a record with no start (1.9.x on macOS): its pid, as the hook runner
    return "proven" if os_start == record.dashboard_start else "not-ours"   # unreadable or another: reused


def _os_code(sys_platform: str) -> Optional[ModuleType]:
    """*sys_platform*'s OS code, None when this copy does not hold it: an install keeps only its own OS's, so a proof
    as another OS has no code to ask and can not tell (the TypeScript client answers alike)."""
    try:
        return for_platform(sys_platform)
    except ModuleNotFoundError:
        return None


def _prove_on_mac(port: int, record: _Recorded, now: Callable[[], float]) -> ListenerProof:
    macos = _os_code("darwin")
    if macos is None:
        return "could-not-tell"
    if not macos.lookup_installed(record.home):
        return "could-not-tell"   # U4: no lookup to ask is no proof, never "unchecked"
    # WHY kept, and keyed so: while the recorded listener runs it holds the port, so nothing else can take it; a new
    # record (another pid or start), the process gone or 30 s passed each prove it again.
    key, start = (str(record.home), port), record.engine_start if record.engine_start is not None else record.dashboard_start
    with _kept_lock:
        last = _kept.pop(key, None)
    if last is not None and last[:2] == (record.pid, start) and now() - last[2] < PROOF_TTL_SECONDS and _alive(record.pid):
        with _kept_lock:
            _kept[key] = last
        return "proven"
    found = macos.listener_of(port, record.home)
    if found is None:
        return "could-not-tell"
    if found.pid != record.pid:
        return "not-ours"
    proof = _start_holds(record, found.start, found.start)   # macOS: the lookup's start is unix seconds, the OS's unit
    if proof == "proven":
        with _kept_lock:
            _kept[key] = (record.pid, start, now())
    return proof


def _prove_on_linux(port: int, record: _Recorded, root: Optional[str], host: str) -> ListenerProof:
    linux = _os_code("linux")
    if linux is None:
        return "could-not-tell"
    if record.listeners is not None:
        return _by_marks(record, linux.listening_marks(port), host)
    root = linux.PROC_ROOT if root is None else root
    owner = linux.listening_owner(port, root)
    if owner is None:
        return "could-not-tell"
    if owner != record.pid:
        return "not-ours"
    return _start_holds(record, linux.started_at(owner, root), linux.start_ticks(owner, root))


#: The loopback a client reaches a listener bound to every address through (the hook runner's ``identity._ANY``).
_ANY = {"0.0.0.0": "127.0.0.1", "::": "::1"}


def _reaches_recorded(host: str, where: _Where) -> bool:
    """Whether a connection to *host* lands on a recorded socket: *host* is one of their addresses, or the loopback of
    a recorded every-address socket; never a name to look up (``localhost`` may resolve to ``::1`` first)."""
    return host in where.addresses or any(_ANY.get(address) == host for address in where.addresses)


def _by_marks(record: _Recorded, seen: Optional[set[tuple[int, int, int]]], host: str) -> ListenerProof:
    """The proof by the dashboard's recorded socket marks, the hook runner's rule (its ``identity._by_marks``), from
    the kernel's LISTEN sockets on the port (*seen*: ``(inode, cookie, uid)``). WHY: the dashboard makes itself
    undumpable, so no reader of descriptors can name its pid on Linux; a socket's cookie is the kernel's, unique for the
    whole boot, and its uid is who made it.

    With the record's addresses (:class:`_Where`) and no SO_REUSEPORT on its sockets: every recorded socket is there
    with its cookie and this user's uid, and *host* (where this client connects) is a recorded address. Another
    listener elsewhere (a stranger's ``::1`` beside the dashboard's ``127.0.0.1``) does not unprove it, since this
    client never talks to it, and the kernel refuses a second listener on a recorded address and port without
    SO_REUSEPORT. With SO_REUSEPORT, or a record without addresses: every listener on the port is exactly a recorded
    one, all this user's. A squatter's socket after the dashboard stopped has another cookie. No listener, or the kernel
    not asked: "could-not-tell"."""
    if not seen:
        return "could-not-tell"
    uid, recorded = os.getuid(), record.listeners or frozenset()  # windows-footgun: ok (Linux only)
    if record.where is not None and not record.where.reuse_port:
        mine = {(inode, cookie) for inode, cookie, owner in seen if owner == uid}
        return "proven" if recorded <= mine and _reaches_recorded(host, record.where) else "not-ours"
    ours = {(inode, cookie) for inode, cookie, _uid in seen} == recorded and all(owner == uid for *_, owner in seen)
    return "proven" if ours else "not-ours"


def prove_listener(port: int, home: Optional[os.PathLike] = None, *, platform: str = sys.platform,
                   environ: Mapping[str, str] = os.environ, root: Optional[str] = None,
                   now: Callable[[], float] = time.monotonic, host: str = LOOPBACK) -> ListenerProof:
    """Whether the process listening on *port* is the engine recorded in *home* (module doc). *home*: the engine's
    home, else the homes discovery expects (``BLACKBOX_HOME``, then ``<HERMES_HOME>/blackbox``). *root*: Linux's /proc
    (``platform.linux.PROC_ROOT`` when None). *host*: the address this program connects to the engine on (the client's
    own, 127.0.0.1): on Linux a dashboard proved by its recorded socket marks must be reached there. Only *platform*'s
    own OS code is imported (``platform.for_platform``)."""
    if platform not in CHECKED_PLATFORMS:
        return "unchecked"
    record = _record_for(int(port), Path(home) if home is not None else None, environ)
    if record is None:
        return "could-not-tell"
    return _prove_on_mac(int(port), record, now) if platform == "darwin" else _prove_on_linux(int(port), record, root, host)


__all__ = ["CHECKED_PLATFORMS", "PROOF_TTL_SECONDS", "RECORDED_SLACK_SECONDS", "ListenerProof", "prove_listener"]
