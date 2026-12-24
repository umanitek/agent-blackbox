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
from typing import Callable, Literal, Mapping, Optional, Sequence

from . import discovery, errors
from .platform import linux, macos

ListenerProof = Literal["proven", "not-ours", "could-not-tell", "unchecked"]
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
    (``dashboard_start`` in this OS's own units, equal; None when it keeps none)."""

    home: Path
    pid: int
    engine_start: Optional[int]
    dashboard_start: Optional[int]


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
    return _Recorded(home, row["pid"], None, start if type(start) is int else None)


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
            return _Recorded(candidate, record.pid, record.started_at, None)
    return next((found for found in (_dashboard_record(each, port) for each in homes) if found is not None), None)


def _start_holds(record: _Recorded, unix_start: Optional[float], os_start: Optional[int]) -> ListenerProof:
    if record.engine_start is not None:
        if unix_start is None:
            return "could-not-tell"
        return "proven" if unix_start <= record.engine_start + RECORDED_SLACK_SECONDS else "not-ours"
    if record.dashboard_start is None:
        return "proven"   # a record with no start (1.9.x on macOS): its pid, as the hook runner
    return "proven" if os_start == record.dashboard_start else "not-ours"   # unreadable or another: reused


def _prove_on_mac(port: int, record: _Recorded, now: Callable[[], float]) -> ListenerProof:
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


def _prove_on_linux(port: int, record: _Recorded, root: str) -> ListenerProof:
    owner = linux.listening_owner(port, root)
    if owner is None:
        return "could-not-tell"
    if owner != record.pid:
        return "not-ours"
    return _start_holds(record, linux.started_at(owner, root), linux.start_ticks(owner, root))


def prove_listener(port: int, home: Optional[os.PathLike] = None, *, platform: str = sys.platform,
                   environ: Mapping[str, str] = os.environ, root: str = linux.PROC_ROOT,
                   now: Callable[[], float] = time.monotonic) -> ListenerProof:
    """Whether the process listening on *port* is the engine recorded in *home* (module doc). *home*: the engine's
    home, else the homes discovery expects (``BLACKBOX_HOME``, then ``<HERMES_HOME>/blackbox``)."""
    if platform not in CHECKED_PLATFORMS:
        return "unchecked"
    record = _record_for(int(port), Path(home) if home is not None else None, environ)
    if record is None:
        return "could-not-tell"
    return _prove_on_mac(int(port), record, now) if platform == "darwin" else _prove_on_linux(int(port), record, root)


__all__ = ["CHECKED_PLATFORMS", "PROOF_TTL_SECONDS", "RECORDED_SLACK_SECONDS", "ListenerProof", "prove_listener"]
