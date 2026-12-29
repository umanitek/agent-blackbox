"""The back-stop for a Hermes that started WITHOUT Blackbox: its plugin did not load, or its guard
did not come up — one HIGH "running without Blackbox" finding each time, read from Hermes's own log.

Private security finding (2026-11-26, Linux round L7,
High; BB-LINUX-PENDING-cc89c4): Hermes dropped the plugin when its load overran Hermes's deadline
(and, on that busy VM, when another plugin's abandoned loader raced it: "dictionary changed size
during iteration"). The agent then ran unguarded and nothing said so — a dropped plugin has no
hook left to report with. ``register()`` is now microseconds (``guard.startup``), but a load can
still fail in ways Blackbox cannot prevent from inside (a Hermes fault, a broken file), so the
failure is watched from OUTSIDE the agent: the dashboard reads Hermes's ``errors.log`` (WARNING
and above, every home: the main one and each profile) for the lines Hermes and the guard write
when that happens:

* Hermes: ``Failed to load plugin 'blackbox': <reason>``;
* Hermes: ``Refusing to load plugin 'blackbox' — removed from the Hermes plugin catalog: <reason>`` —
  its list of removed plugins names Blackbox (``kernel.agent_hosts.hermes_catalog``);
* the guard (``guard.startup.BROKEN_LINE``): ``Blackbox could not start in this Hermes: <reason>``;
* the guard (``guard.startup.LOST_LINE``): ``Blackbox could not record this Hermes session: …`` —
  Hermes ended before the guard was up and early hook calls went unrecorded (Linux round L8,
  BB-LINUX-PENDING-15778e): one MEDIUM finding (:data:`UNRECORDED_ID`), never silent.

Read incrementally (a byte cursor per log in ``agent-hooks/hermes-load-cursor.json``, a new file
after rotation read from its start). Each line is reported once, also across a cursor lost with a
restart (its id is looked for among the newest findings). The FIRST look at a log is a baseline
(Linux round L8, BB-LINUX-PENDING-d3b0c1: after an upgrade the new detector reported the old
log's 19 and 34 drops as HIGH findings dated now): it reads only the last
:data:`FIRST_LOOK_BYTES`, ignores every line older than the START of the last install or upgrade
(:data:`UPGRADE_BEGAN`; no install known: every line), and reports what remains as ONE finding that
counts them. After every upgrade the log is read again from that start, once: the dashboard of the version before may have
read a line first and moved the shared bookmark (BB-INSTALL-019). What it told already is not told twice.

The process behind each line is kept (``agent-hooks/hermes-unguarded.json``) and named by
:func:`still_running`, in the live view and in health, until it ends or Blackbox sees a session in it.

The log names no process. A line is tied to the last Hermes that started within
``hermes_process.LOAD_SECONDS`` before it and in which Blackbox has seen nothing. An upgrade's line that
fits none names nobody: :func:`may_still_run` says a Hermes may be open without Blackbox, until none
from before that line is left that Blackbox has not seen, and for a day at most. The finding is recorded once.

WHAT IT CANNOT SEE: a gateway Blackbox has seen that loads its plugins again, and fails, hours later; a plugin the person disabled (their choice, shown by ``attach``),
or a log an unguarded agent rewrote — an agent runs as the person, so this is a back-stop beside
the fast start, not a boundary.

Usage (the dashboard's observer look, every few seconds)::

    hermes_load.catch_up()        # how many findings were recorded
    hermes_load.still_running()   # the live view's rows: each Hermes known to run without Blackbox now
    hermes_load.may_still_run()   # True: one that could not be named may be open
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from ..kernel import constants
from ..kernel.agent_hosts import HERMES_ID, HERMES_NAME, hermes_catalog
from ..kernel.bounded_files import read_json_object, write_json_object
from . import observe
from .instances import hermes_record, store
from .observe import hermes_process
from .unguarded import UNGUARDED_ID

logger = logging.getLogger(__name__)

#: The plugin's name as Hermes logs it (``plugin.yaml``'s ``name``).
PLUGIN_NAME = "blackbox"
#: The guard's own line when it cannot start (``guard.startup.BROKEN_LINE``; agent_hooks does not import guard).
BROKEN_LINE = "Blackbox could not start in this Hermes"
#: The guard's line when Hermes ended before it could record a session (``guard.startup.LOST_LINE``).
LOST_LINE = "Blackbox could not record this Hermes session"
#: What Hermes adds to its refusal: advice to remove the plugin, not repeated to the person.
_REFUSAL_ADVICE = "; run `hermes plugins remove`"
#: How a finding that counts several lines says so (:func:`_summary`), and the length of a line's time.
_COUNTED = re.compile(r"^.{19}: \d+ times since Blackbox was installed, last at (.{19});")
_STAMP = 19
_MAX_GIVEN_REASON = 120   #: how much of the catalogue's own reason the finding shows
#: One log line; Hermes puts the session's id in brackets after the level when a session is on.
_LINE = re.compile(
    r"^(?P<at>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\S*\s+\w+(?:\s+\[[^\]]*\])?\s+\S+:\s+"
    rf"(?:Failed to load plugin '{PLUGIN_NAME}': (?P<load>.*)|{re.escape(BROKEN_LINE)}: (?P<start>.*)"
    rf"|Refusing to load plugin '{PLUGIN_NAME}'\W+removed from the Hermes plugin catalog:(?P<refused>.*)"
    rf"|{re.escape(LOST_LINE)}: (?P<lost>.*))$")
#: A Hermes session whose early hook calls were not recorded.
UNRECORDED_ID = "agent:hermes-session-unrecorded"
MATCHED = "hermes-without-blackbox"
#: What a matching line says: the load failed, the guard did not start, Hermes refused the plugin as
#: removed from its catalogue, or a session went unrecorded.
LOAD, START, REFUSED, LOST = "load", "start", "refused", "lost"
#: A load that failed during an upgrade, in a Hermes that could not be told among those still open.
UNTIED = "untied"
#: The finding's field that says whether that Hermes is still open, for the notice (``notify.unguarded_words``).
STATE, OPEN, MAY_BE_OPEN = "state", "open", "may-be-open"
#: The most read from one log in one look, and on the first look at it (its end only).
MAX_READ_BYTES = 512 * 1024
FIRST_LOOK_BYTES = 256 * 1024
#: The installer's manifest, rewritten by every successful install or upgrade: its time is the install's.
INSTALL_MANIFEST = ("install-manifest", "manifest.tsv")
#: Its time is the START of the last upgrade: the installers write it before their first change.
UPGRADE_BEGAN = "upgrade-began"
#: How long after its log line "a Hermes may still run without Blackbox" is said. WHY it ends: a gateway from before the
#: upgrade, idle for days, would keep it said for ever; the finding stays, so a day of saying it in status is enough.
MAY_STILL_RUN_SECONDS = 24 * 3600.0
#: Profiles looked at besides the main home.
MAX_PROFILES = 32
RECENT_SCANNED = 500
_lock = threading.Lock()
_reported: set[str] = set()


def _cursor_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "hermes-load-cursor.json"


def logs() -> list[Path]:
    """Every Hermes home's ``logs/errors.log``: the main home, then each profile's."""
    root = constants.hermes_root()
    homes = [root]
    try:
        homes += sorted(path for path in (root / "profiles").iterdir() if path.is_dir())[:MAX_PROFILES]
    except OSError:
        pass   # no profiles folder: the main home only
    return [home / "logs" / "errors.log" for home in homes]


def _new_lines(path: Path, cursor: dict[str, Any]) -> tuple[str, Optional[dict[str, int]], bool]:
    """(complete new lines of *path*, its next cursor entry, first look?) — ("", None, False) when unreadable."""
    try:
        stat = path.stat()
    except OSError:
        return "", None, False
    entry = cursor.get(str(path))
    known = isinstance(entry, dict) and entry.get("inode") == stat.st_ino and isinstance(entry.get("offset"), int) \
        and entry["offset"] <= stat.st_size
    first = not isinstance(entry, dict)
    start = int(entry["offset"]) if known else max(0, stat.st_size - FIRST_LOOK_BYTES) if first else 0
    if start >= stat.st_size:
        return "", {"inode": stat.st_ino, "offset": stat.st_size}, first
    try:
        with open(path, "rb") as handle:
            handle.seek(start)
            chunk = handle.read(MAX_READ_BYTES)
    except OSError:
        return "", None, False
    complete = chunk[:chunk.rfind(b"\n") + 1]   # a line still being written waits for the next look
    if not complete and len(chunk) == MAX_READ_BYTES:
        complete = chunk   # one line longer than a whole read: judged by its start, never waited for again
    return complete.decode("utf-8", "replace"), {"inode": stat.st_ino, "offset": start + len(complete)}, first


def _when(stamp: str) -> float:
    try:
        return time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M:%S"))   # Hermes logs local time
    except (ValueError, OverflowError):
        return 0.0


def _call_id(path: Path, line: str) -> str:
    return "hermes-load:" + hashlib.sha256(f"{path}\n{line}".encode("utf-8", "replace")).hexdigest()[:24]


def _finding(home: str, reason: str, stamp: str, kind: str = LOAD, state: str = "") -> dict[str, Any]:
    if kind == LOST:
        return {"identifier": UNRECORDED_ID, "category": "escalation", "severity": "medium",
                "title": f"A {HERMES_NAME} session was not fully recorded"[:200], "tool_name": HERMES_ID, "matched": MATCHED,
                "evidence": f"{stamp}: {reason}"[:300], "confirmed": False, "source": "custom", "kind": "flag-only",
                "advice": (f"{HERMES_NAME} ended while Blackbox was still starting on a very busy computer, so the start of "
                           "that session (and what it asked the model) is missing from Blackbox's history. Its tool calls "
                           "were still checked."),
                "fields": {"agent": HERMES_ID, "folder": home[:400]}}
    title = f"A {HERMES_NAME} may still run without Blackbox" if kind == UNTIED else f"{HERMES_NAME} started without Blackbox"
    return {"identifier": UNGUARDED_ID, "category": "escalation", "severity": "high",
            "title": title[:200], "tool_name": HERMES_ID, "matched": MATCHED,
            "evidence": f"{stamp}: {reason}"[:300], "confirmed": False, "source": "custom", "kind": "flag-only",
            "advice": (f"Hermes did not load Blackbox at this start, so nothing that {HERMES_NAME} session did was checked "
                       f"or recorded. {_what_to_do(home, kind)}"),
            "fields": {"agent": HERMES_ID, "folder": home[:400], STATE: REFUSED if kind == REFUSED else state}}


def _what_to_do(home: str, kind: str) -> str:
    if kind == UNTIED:
        return "It started during the upgrade and may still be open: close every Hermes you had open then and start it again."
    if kind != REFUSED:
        return "Restart Hermes; if it happens again, run `blackbox status`."
    return ("Its list of removed plugins names Blackbox. If you did not expect that, delete the copy Hermes saved "
            f"({hermes_catalog.saved_in(home)}; Hermes fetches a new one) and restart Hermes.")


def _time_of(*parts: str) -> float:
    try:
        return constants.blackbox_home().joinpath(*parts).stat().st_mtime
    except OSError:
        return 0.0


def _install_times() -> tuple[float, float]:
    """``(began, ended)`` of the last install or upgrade. *ended* is 0.0 while one runs: the manifest is written last, so
    one older than the start is the install before. A first install notes no start: both are its end. (0.0, 0.0): unknown."""
    ended = _time_of(*INSTALL_MANIFEST)
    began = _time_of(UPGRADE_BEGAN) or ended
    return began, ended if ended >= began else 0.0


#: One matching line: (call id, reason, stamp, its kind, whether its Hermes is still open: OPEN, MAY_BE_OPEN or "").
Match = tuple[str, str, str, str, str]


def _kind_and_reason(found: re.Match[str]) -> tuple[str, str]:
    """Which of the lines *found* is, and why in plain words."""
    if found["load"] is not None:
        return LOAD, found["load"].strip()
    if found["lost"] is not None:
        return LOST, found["lost"].strip()
    if found["refused"] is not None:
        given = found["refused"].strip().removesuffix(_REFUSAL_ADVICE)[:_MAX_GIVEN_REASON] or "no reason recorded"
        return REFUSED, f"Hermes refused to load Blackbox: it is listed as removed in Hermes's plugin catalogue ({given})"
    return START, f"its guard did not start ({found['start']})"


def _matches(path: Path, text: str, first: bool) -> Iterable[Match]:
    """Each line of *text* that says Hermes runs without Blackbox or lost a session's record; on the
    first look at a log only those since the last install or upgrade began (none when that is unknown)."""
    since = int(_install_times()[0]) if first else 0   # the log's times are whole seconds
    for line in text.splitlines():
        found = _LINE.match(line.strip())
        if found is None or (first and (not since or _when(found["at"]) < since)):
            continue
        kind, reason = _kind_and_reason(found)
        yield _call_id(path, line.strip()), reason, found["at"], kind, ""


def _summary(matches: list[Match]) -> list[Match]:
    """A first look's matches as ONE: the earliest, counted (BB-LINUX-PENDING-d3b0c1 — never a burst)."""
    if len(matches) <= 1:
        return matches
    _first_id, reason, stamp, kind, _state = matches[0]
    kinds, states = {match[3] for match in matches}, {match[4] for match in matches}
    if len(kinds) > 1:   # a start without Blackbox outweighs a lost record, and a refusal has its own advice
        kind = next((each for each in (REFUSED, LOAD, START) if each in kinds), UNTIED)
    joined = "hermes-load:" + hashlib.sha256("\n".join(match[0] for match in matches).encode("utf-8")).hexdigest()[:24]
    return [(joined, f"{len(matches)} times since Blackbox was installed, last at {matches[-1][2]}; first: {reason}",
             stamp, kind, next((state for state in (OPEN, MAY_BE_OPEN) if state in states), ""))]


def _unseen(table: Mapping[int, observe.Proc]) -> list[hermes_process.Hermes]:
    """The Hermes processes in which Blackbox has seen nothing since they started: one it has seen loaded it."""
    last: dict[int, float] = {}
    for item in store.all_instances():
        if item.agent == HERMES_ID and item.pid:
            last[item.pid] = max(item.last, last.get(item.pid, 0.0))
    return [proc for proc in hermes_process.sessions(table) if last.get(proc.pid, 0.0) < proc.started]


def _still_named(rows: list[dict[str, Any]], unseen: list[hermes_process.Hermes]) -> list[dict[str, Any]]:
    """The *rows* whose process (the same one, by its start) is still among the *unseen*."""
    started = {proc.pid: proc.started for proc in unseen}
    return [row for row in rows if row["pid"] in started and abs(started[row["pid"]] - row["started"]) <= 2 * hermes_process.SLACK_SECONDS]


def _may_be(unseen: list[hermes_process.Hermes], logged_at: float, named: list[dict[str, Any]]) -> bool:
    """Whether a Hermes that could have written a line at *logged_at* still runs, the *named* ones apart."""
    pids = {row["pid"] for row in named}
    return any(proc.started <= logged_at + hermes_process.SLACK_SECONDS and proc.pid not in pids for proc in unseen)


def still_running() -> list[dict[str, Any]]:
    """The Hermes processes known to run without Blackbox now, as the live view's ``unprotected`` rows. The process list
    is read only when one is on record. The reason never repeats the log's words: any program can write there."""
    rows = hermes_record.recorded().named
    return [{"pid": row["pid"], "agent": HERMES_ID, "name": HERMES_NAME, "launch": "interactive", "profile": str(row.get("home") or ""),
             "started": float(row["started"]), "status": "unprotected", "folder": "",
             "reason": "Hermes could not load Blackbox when this session started. Close it and start it again."}
            for row in (_still_named(rows, _unseen(observe.read_table())) if rows else [])]


def may_still_run() -> bool:
    """Whether a Hermes that lost Blackbox during the last upgrade may still run without being named: a line could not be
    tied to a process, and a Hermes from before that line, in which Blackbox has seen nothing, is still open.
    False :data:`MAY_STILL_RUN_SECONDS` after that line, whatever runs: the finding has said it."""
    record = hermes_record.recorded()
    if time.time() - record.untied_at > MAY_STILL_RUN_SECONDS:
        return False
    unseen = _unseen(observe.read_table())
    return _may_be(unseen, record.untied_at, _still_named(record.named, unseen))


def _with_their_process(matches: list[Match], home: str, first: bool) -> list[Match]:
    """*matches* as they are told, each tied to the process that wrote it where one fits; what is still open is kept on
    record. A line of the upgrade itself that fits none says so when a Hermes that may have written it still runs (once
    while that stands). With no such Hermes it is told as any failed load: never left out because no process was
    recognised. The process list is read and searched ONCE, whatever the number of lines (an agent can write to this log,
    and the look that waits for this also puts removed hooks back)."""
    if not matches:
        return matches
    (began, ended), unseen, record = _install_times(), _unseen(observe.read_table()), hermes_record.recorded()
    named, told = _still_named(record.named, unseen), []
    now, until = time.time(), ended or began + MAY_STILL_RUN_SECONDS   # an upgrade that never finished is over a day later
    stands = now - record.untied_at <= MAY_STILL_RUN_SECONDS and _may_be(unseen, record.untied_at, named)
    untied_at = record.untied_at if stands else 0.0
    for match in matches:
        call_id, reason, stamp, kind, _state = match
        at = min(_when(stamp), now)   # anything can write to the log: a line dated ahead is one of now
        in_upgrade = bool(began) and int(began) <= at < int(until)
        proc = None if kind == LOST else hermes_process.wrote(unseen, at, [row["pid"] for row in named])
        if proc is not None:
            match = (call_id, reason, stamp, kind, OPEN)
            if all(row["pid"] != proc.pid for row in named):
                named.append({"pid": proc.pid, "started": proc.started, "home": home[:400]})
        elif in_upgrade and kind != LOST and _may_be(unseen, at, named):
            said, untied_at = bool(untied_at), max(untied_at, at)
            if said and not first:
                continue
            match = (call_id, reason, stamp, kind if kind == REFUSED else UNTIED, MAY_BE_OPEN)
        told.append(match)
    hermes_record.keep(hermes_record.Record(named, untied_at, record.install))
    return told


def _read_before(path: Path, entry: dict[str, Any], now_at: dict[str, int]) -> str:
    """The end of what was read of *path* before its bookmark *entry* ("" when the log was replaced since: read whole)."""
    end = entry.get("offset")
    if entry.get("inode") != now_at["inode"] or not isinstance(end, int) or not 0 < end <= now_at["offset"]:
        return ""
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, end - FIRST_LOOK_BYTES))
            return handle.read(min(end, FIRST_LOOK_BYTES)).decode("utf-8", "replace")
    except OSError:
        return ""


def _untold(matches: list[Match], home: str, findings: list[dict[str, Any]]) -> list[Match]:
    """The *matches* no finding on record tells: neither by its own id nor among the lines one finding counts."""
    ids = {str(found.get("tool_call_id") or "") for found in findings}
    counted = [(found["evidence"][:_STAMP], said[1]) for found in findings if found.get("workspace") == home
               and (said := _COUNTED.search(str(found.get("evidence") or "")))]
    return [match for match in matches if match[0] not in ids and not any(since <= match[2] <= last for since, last in counted)]


def catch_up() -> int:
    """Record one HIGH finding per new line in Hermes's logs that says it runs without Blackbox;
    how many were recorded. Fail-open: 0 on any error. Writes nothing with no Blackbox home."""
    from .. import audit   # late: only the observer's look asks
    if not constants.blackbox_home().is_dir():
        return 0
    try:
        with _lock:
            cursor = read_json_object(_cursor_path()) or {}
            began, record = _install_times()[0], hermes_record.recorded()
            again = bool(began) and record.install != began   # the first look since this upgrade began
            fresh: list[tuple[str, str, str, str, str, str]] = []
            for path in logs():
                text, entry, first = _new_lines(path, cursor)
                if entry is None:
                    continue
                home = str(path.parent.parent)
                earlier = list(_matches(path, _read_before(path, cursor[str(path)], entry), True)) if again and not first else []
                cursor[str(path)] = entry
                found = _with_their_process(earlier + list(_matches(path, text, first)), home, first)
                if earlier:
                    ids = {match[0] for match in earlier}
                    missed = _untold([match for match in found if match[0] in ids], home, audit.read_findings(limit=RECENT_SCANNED))
                    found = _summary(missed) + [match for match in found if match[0] not in ids]
                fresh += [(*match, home) for match in (_summary(found) if first else found) if match[0] not in _reported]
            write_json_object(_cursor_path(), cursor, what="the Hermes load-log cursor")
            if again:
                record = hermes_record.recorded()
                record.install = began
                hermes_record.keep(record)
            if not fresh:
                return 0
            known = {str(found.get("tool_call_id") or "") for found in audit.read_findings(limit=RECENT_SCANNED)}
            recorded = 0
            for call_id, reason, stamp, kind, state, home in fresh:
                _reported.add(call_id)
                if call_id in known:
                    continue
                audit.record_for(HERMES_ID, event="unguarded_run", workspace=home, findings=[_finding(home, reason, stamp, kind, state)],
                                 detail={"decision": "flag", "tool_name": HERMES_ID, "tool_call_id": call_id,
                                         "agent": HERMES_ID, "workspace": home})
                recorded += 1
            return recorded
    except Exception:   # health: allow BLE001 -- fail open: the observer's look goes on without this back-stop
        logger.debug("blackbox: Hermes's load log not read", exc_info=True)
        return 0


__all__ = ["BROKEN_LINE", "LOST_LINE", "MATCHED", "PLUGIN_NAME", "UNRECORDED_ID", "catch_up", "logs", "may_still_run", "still_running"]
