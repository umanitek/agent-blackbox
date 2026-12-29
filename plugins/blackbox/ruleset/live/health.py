"""What the live lookups could and could not answer — the record every surface reads.

Lookups run inside the agent's process; `blackbox status` and the dashboard run
in others. So the state lives in one small file in the Blackbox home
(``verified_lookup_state.json``), written only on a transition (ok → degraded,
degraded → ok) or at most once a minute while degraded — never once per tool call.

Why this exists (LES-011): a lookup that could not tell lets the action through
(Blackbox never breaks the host agent) but must never LOOK like protection. With
the fallback index off by default, this file is how "verified protection is
paused" reaches the operator.

Pattern: Global Object — one :data:`HEALTH` recorder per process, like
``community.PULSE``; tests build their own :class:`LookupHealth` on a temp path.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Optional

from ...kernel import constants
from ...kernel.bounded_files import atomic_write

logger = logging.getLogger(__name__)

OK = "ok"
DEGRADED = "degraded"
UNKNOWN = "unknown"

#: While degraded, the file is refreshed (failure count, last time) at most this often.
WRITE_INTERVAL_SECONDS = 60.0


@dataclass(frozen=True)
class LookupState:
    """``state`` — ``ok`` / ``degraded`` / ``unknown`` (never recorded);
    ``reason`` — the store's reason while degraded; ``since`` — epoch seconds the
    current state began; ``failures`` — lookups that could not tell since it began;
    ``last_at`` — epoch seconds of the last lookup recorded; ``ended_*`` — the last degraded
    episode that is over (its start, end, reason and failures; ``ended_since`` 0.0: none), kept so
    an outage that began and ended while no dashboard looked is still said once (L8,
    BB-LINUX-PENDING-7227a5: the store was OOM-killed mid-run and was back before the dashboard).
    ``store_answers`` — degraded although the store answers: some verified assets are not believed
    (gone from the node's list or its store, or changed), so no lookup can CLEAR a package, but every
    lookup still runs and its hits stand; the breaker is only for a store that does not answer (BB-095);
    ``ended_store_answers`` — the same for the last episode that is over."""

    state: str = UNKNOWN
    reason: str = ""
    since: float = 0.0
    failures: int = 0
    last_at: float = 0.0
    ended_since: float = 0.0
    ended_until: float = 0.0
    ended_reason: str = ""
    ended_failures: int = 0
    store_answers: bool = False
    ended_store_answers: bool = False

    @property
    def degraded(self) -> bool:
        return self.state == DEGRADED

    def problem(self) -> str:
        """One line for the health alarm, "" when lookups are fine or never ran."""
        if not self.degraded:
            return ""
        minutes = max(0, int((time.time() - self.since) // 60))
        return f"{self.reason or 'the store did not answer'} ({self.failures} lookup(s) over {minutes} min)"


class LookupHealth:
    """Records lookup outcomes (:meth:`record`) and reads the state back (:meth:`read`).

    Usage: ``HEALTH.record(answer)`` after every live lookup (the lookup does
    this itself); ``HEALTH.read().problem()`` from status / health."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._state: Optional[LookupState] = None
        self._written_at = 0.0

    def _file(self) -> Path:
        return self._path or constants.blackbox_home() / "verified_lookup_state.json"

    def record(self, known: bool, reason: str = "", now: Optional[float] = None, *, store_answers: bool = False) -> None:
        """One lookup happened: *known* when the store answered (hit or clean). Not *known* with
        *store_answers*: the store answered, but the assets named in *reason* are not believed."""
        now = time.time() if now is None else now
        with self._lock:
            self._record_locked(known, reason, now, store_answers)

    def record_measured(self, seen: LookupState, known: bool, reason: str = "", *, store_answers: bool = False) -> bool:
        """Record a re-measure that began on *seen* (what :meth:`reload` returned before the store was asked), unless a
        lookup recorded something since, in this process or another (the file); False when it was dropped.

        WHY: the re-measure waits for the store outside the lock (up to 5 s), and an agent's lookup that failed
        meanwhile is newer than the probe's answer: recording over it would end a pause the newer lookup started."""
        with self._lock:
            shared = self._read_file()
            newer = [state for state in (shared if shared.state in (OK, DEGRADED) else None, self._state)
                     if state is not None and _generation(state) != _generation(seen)]
            if newer:
                self._state = max(newer, key=lambda state: state.last_at)
                return False
            self._record_locked(known, reason, time.time(), store_answers)
            return True

    def _record_locked(self, known: bool, reason: str, now: float, store_answers: bool) -> None:
        current = self._state or self._read_file()
        if known:
            if current.state == OK:
                self._state = current   # kept: the hot path never re-reads the file in steady state
                return                                   # steady state: nothing to write
            ended = (current.since, now, current.reason, current.failures) if current.degraded else \
                (current.ended_since, current.ended_until, current.ended_reason, current.ended_failures)
            answered = current.store_answers if current.degraded else current.ended_store_answers
            self._state = LookupState(OK, "", now, 0, now, *ended, ended_store_answers=answered)
            self._write(now, force=True)
            return
        if current.degraded:
            self._state = replace(current, reason=reason or current.reason, failures=current.failures + 1, last_at=now,
                                  store_answers=store_answers)
            # every surface reads which kind it is, and why: a new reason is written at once (BB-098: an emptied
            # store's reason replaced "timeout"); the same reason again stays throttled (the hot path)
            self._write(now, force=store_answers != current.store_answers or bool(reason and reason != current.reason))
        else:
            self._state = replace(current, state=DEGRADED, reason=reason, since=now, failures=1, last_at=now,
                                  store_answers=store_answers)
            self._write(now, force=True)
            if store_answers:
                logger.warning("blackbox: verified lookups degraded — %s; checks still run and flag what they "
                               "match, but clear no package until it ends", reason)
            else:
                logger.warning("blackbox: verified lookups degraded — %s; actions are not checked against the "
                               "verified graph until the store answers again", reason or "store did not answer")

    def reload(self) -> LookupState:
        """Re-read the state every process shares (the file) into this process's view, and return it. A process that
        recorded "ok" keeps that view and so never sees a pause another process wrote: a reader that must see every
        process's lookups (the dashboard's re-measure, BB-098) reloads first.

        Only a state the file proves (ok or degraded) replaces this process's view: a missing or unreadable file reads
        as unknown, and taking that would end a pause this process saw, so it would say nothing is wrong until its
        next failed lookup (fail open). Such a file keeps the view this process has."""
        with self._lock:
            shared = self._read_file()
            if shared.state in (OK, DEGRADED) or self._state is None:
                self._state = shared
            return self._state

    def read(self) -> LookupState:
        """The recorded state (this process's copy when it has one, else the file)."""
        with self._lock:
            return self._state or self._read_file()

    def _read_file(self) -> LookupState:
        try:
            data: dict[str, Any] = json.loads(self._file().read_text(encoding="utf-8-sig"))
            return LookupState(str(data.get("state", UNKNOWN)), str(data.get("reason", "")),
                               float(data.get("since", 0.0)), int(data.get("failures", 0)),
                               float(data.get("last_at", 0.0)), float(data.get("ended_since", 0.0)),
                               float(data.get("ended_until", 0.0)), str(data.get("ended_reason", "")),
                               int(data.get("ended_failures", 0)), data.get("store_answers") is True,
                               data.get("ended_store_answers") is True)
        except (OSError, ValueError, TypeError):
            return LookupState()

    def _write(self, now: float, *, force: bool) -> None:
        if not force and now - self._written_at < WRITE_INTERVAL_SECONDS:
            return
        try:
            path = self._file()
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(path, json.dumps(asdict(self._state)))
            self._written_at = now
        except OSError as exc:  # pragma: no cover - fail open: the state is still in memory
            logger.debug("blackbox: lookup state not written: %s", exc)


def _generation(state: LookupState) -> tuple[str, float, int, float]:
    """What changes with every recorded lookup: two states with one generation saw the same lookups."""
    return state.state, state.since, state.failures, state.last_at


HEALTH = LookupHealth()
