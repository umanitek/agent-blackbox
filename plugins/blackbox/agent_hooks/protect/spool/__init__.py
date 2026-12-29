"""The hook spool: events a coding agent's hook could not hand to the dashboard, recorded once the
dashboard is back — so a refusal is never lost because the dashboard was down.

Linux round L8 (BB-LINUX-PENDING-e6e905, Medium): with the dashboard stopped, a SANDBOXED agent's
refusal left no audit row, finding or session (a hooks-only agent's left two). Inside the sandbox
Blackbox's data folder is read-only, and below Linux 6.12 the kernel kills every process of the
sandbox's PID namespace when the agent ends, so the runner's detached recorder could neither write
nor outlive it. The runner (``judge_here.keep``) now writes such an event, before it ends, into
:func:`folder` (one 0600 file per event, written whole) — and a refusal also into the system
journal (Linux), whose lines the agent can neither change nor delete. :func:`replay`, run by the
dashboard's observer look every few seconds, records them.

Security, said plainly: the spool folder is one the sandbox leaves writable, so the agent can
write, change or delete files in it. Therefore:

* a note about a call the dashboard was asked about counts only when that call's own hook signed it (:mod:`..late_calls`); a
  signed one that comes before that question waits for it (:mod:`.waiting`);
* any other is marked ``NOT_VERIFIED`` wherever a person reads it, and nothing in it is trusted: each event is judged again here by the same checks
  (``events.judge_here``) and only the decision the agent was TOLD and the mode it was made in are kept from the file — a refusal
  stays a refusal ("allowed then, refused now" is recorded as too late: the action ran), the mode of NOW changes neither what
  refused it nor what was let pass and a mode that would not have refused it is not believed (:mod:`.judged_again`). A forged
  file can at most make Blackbox record a judgement of a call the agent could have made anyway;
  nothing of it leaves the machine (agent-hook findings are never shared);
* a refusal's journal mark whose file is gone before the replay read it is itself recorded, as a
  HIGH finding (:data:`REMOVED_ID`) — deleting the evidence is visible;
* the folder is opened once without following links and every file relative to it (by path, after
  the same checks, where the system has no such opening — Windows), only names
  the runner writes (:data:`_NAME`) are read or deleted, only regular files the person owns, at
  most ``judge_here.MAX_SPOOLED_BYTES`` each, at most ``judge_here.MAX_SPOOLED`` of them.

Where there is no system journal (macOS, Windows) ``observe.platform.journal_marks`` says so
(None): the spool files alone are the record there.

Usage (the observer's look)::

    spool.replay()   # how many spooled events were recorded
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import threading
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Any, Optional

from ....kernel import constants
from ....kernel.agent_hosts import BY_ID, DECISION_TOO_LATE, NOT_VERIFIED, RECORDED_LATE
from ....kernel.bounded_files import read_json_object, write_json_object
from .. import late_calls
from . import waiting
from ..judge_here import JOURNAL_TAG, MAX_SPOOLED, MAX_SPOOLED_BYTES, NOT_CHECKED_IN_TIME, UNSPOOLED
from .judged_again import judged_again

logger = logging.getLogger(__name__)

#: A spool file's name as the runner writes it: ``<ns time>-<pid>-<8 hex>.json``.
_NAME = re.compile(r"^\d{1,20}-\d{1,10}-[0-9a-f]{8}\.json$")
#: The finding for a refusal whose spooled record was removed before the dashboard read it.
REMOVED_ID = "agent:hook-record-removed"
#: The audit event of that finding.
REMOVED_EVENT = "hook_record_removed"
#: The finding for a look whose journal read came back full: more refusal marks may wait unread
#: (a flood of forged marks; DOM-006 N12.12). The next look reads on from the cursor.
NOT_READ_ID = "agent:hook-marks-not-read"
#: The audit event of that finding.
NOT_READ_EVENT = "hook_marks_not_read"
#: The most removed-record findings one look writes one by one; the rest are counted in ONE more.
#: WHY (G1.3, LOOP-012): any process of the person can write marks naming records that never existed,
#: and one look reads up to ``observe.platform.JOURNAL_WINDOW`` of them: one finding each would rotate
#: real findings out of the size-capped audit log. A count is never a drop: the last finding says how
#: many more marks named records that are gone.
MAX_REMOVED_FINDINGS = 20
#: How many replayed names are remembered (a journal mark may be read after its file was replayed).
MAX_REMEMBERED = 4 * MAX_SPOOLED
#: How many of the newest audit rows are looked at for a call its hook recorded itself.
ROWS_LOOKED_AT = 5000
#: What a refusal made while the dashboard was away says when its own message is not known.
AWAY_MESSAGE = "Blackbox refused this action while its dashboard was not running."
_lock = threading.Lock()


def folder() -> Path:
    """Where hooks spool events: in the person's cache folder, which Blackbox's sandbox leaves
    writable (Blackbox's own data folder is read-only inside it)."""
    return Path.home() / ".cache" / "blackbox" / "hook-spool"


def _state_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "hook-spool.json"


def _cursor_path() -> Path:
    return constants.blackbox_home() / "agent-hooks" / "hook-journal.cursor"


#: The person this runs as (Windows has no uid; every file's ``st_uid`` is 0 there).
_ME = getattr(os, "getuid", lambda: 0)()
#: Where the folder can be held open and its files reached through it (POSIX); elsewhere by path.
_PINNED = hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd
Folder = int | str


def _open_folder() -> Optional[Folder]:
    """The spool folder, opened without following a link — held open where the system can (so it
    can not be swapped while it is read), else its path once it proved a plain folder of the
    person's; None when it is missing or not such a folder."""
    path = str(folder())
    try:
        if not _PINNED:
            info = os.lstat(path)
            return path if stat.S_ISDIR(info.st_mode) and info.st_uid == _ME else None
        handle = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    if os.fstat(handle).st_uid != _ME:
        os.close(handle)
        return None
    return handle


def _take_bytes(where: Folder, name: str, limit: int) -> Optional[bytes]:
    """What the person's regular file *name* holds (b"" when it is not one, or holds more than *limit*), the file
    deleted; None when it is missing, a link, or can not be deleted (not ours to delete: not ours to record)."""
    path, dir_fd = (name, where) if isinstance(where, int) else (os.path.join(where, name), None)
    try:
        file = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    except OSError:
        return None
    try:
        info = os.fstat(file)
        raw = os.read(file, limit + 1) if stat.S_ISREG(info.st_mode) and info.st_uid == _ME else b""
    finally:
        os.close(file)
    try:
        os.unlink(path, dir_fd=dir_fd)
    except OSError:
        return None
    return raw if len(raw) <= limit else b""


def take_note(name: str, limit: int = 64) -> Optional[str]:
    """The short text file *name* in the spool folder, read as every spooled file is and deleted; None without one."""
    where = _open_folder()
    if where is None:
        return None
    try:
        raw = _take_bytes(where, name, limit)
    finally:
        if isinstance(where, int):
            os.close(where)
    return None if raw is None else raw.decode("utf-8", "replace").strip()


def _take(where: Folder, name: str) -> Optional[dict[str, Any]]:
    """The event in spool file *name* (None when it is not one the runner wrote), deleted first —
    so a file that breaks the replay is never replayed twice."""
    raw = _take_bytes(where, name, MAX_SPOOLED_BYTES)
    try:
        entry = json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return None
    return entry if isinstance(entry, dict) and isinstance(entry.get("body"), dict) else None


def _record_due() -> None:
    """The engine's late answers no hook record came for, but one a hook wrote into the audit itself (outside the sandbox).
    Each is a job of its own, so one that fails loses no other; while the audit can not be read they all stay held."""
    waited = late_calls.due()
    if not waited:
        return
    from .. import events, recorder   # late: events imports the guard
    from .... import audit   # late: only when something waited
    rows = audit.read_audit(limit=ROWS_LOOKED_AT)
    written = {(row.get("framework"), row.get("event"), (row.get("detail") or {}).get("tool_call_id")) for row in rows}
    for judged in waited:
        event = judged.event
        if waiting.about(event):
            continue   # its hook's note may prove to be the record of this call: held until that note is settled
        # A row of an unsigned note is no record of this call: another program could have left it to hide this one.
        unsigned = late_calls.settled(event, own=False) and not late_calls.settled(event, own=True)
        if unsigned or (event["agent"], events.AUDIT_EVENT[event["event"]], event["tool_call_id"]) not in written:
            recorder.submit(partial(events.bookkeep, judged))
        late_calls.done(judged)


def _record(entry: dict[str, Any], waited: bool = False) -> bool:
    """Judge a spooled event again, in the mode it was decided in, and record it with the decision the agent was told.
    *waited*: it came before its call's question (:mod:`.waiting`)."""
    from .. import events   # late: events imports the guard
    if "broken" in entry:   # WHY dropped: any process that can write the spool can write one, and the HIGH it would raise
        # mutes that hour's real alert for the same cause. The hook's own news comes over its proven connection instead.
        logger.warning("blackbox: a spooled note claiming Blackbox does not work was dropped: only the hook's own connection carries that")
        return False
    refused = entry.get("late") is True or entry.get("decided") == "block"   # what the agent was told
    try:
        judged = judged_again(entry, refused, waited)
    except ValueError:
        return False   # not an event: nothing to record
    if judged is None:
        return False
    if refused:
        message = NOT_CHECKED_IN_TIME if entry.get("late") is True else str(judged.verdict.get("message") or AWAY_MESSAGE)
        judged = replace(judged, verdict={**judged.verdict, "decision": "block", "message": message}, blocked=True, decision="block")
    elif judged.blocked:   # allowed then (the judgement did not refuse it), refused now: the action ran
        judged = replace(judged, decision=DECISION_TOO_LATE)
    if entry.get("late") is not True and NOT_VERIFIED not in judged.event:   # the hook answered its agent; only this row is late
        judged = replace(judged, event={**judged.event, RECORDED_LATE: True})
    events.bookkeep(judged)
    return True


def _record_waited() -> int:
    """Record the notes that waited and can be checked now, or waited long enough; how many."""
    recorded = 0
    for entry in waiting.ready():
        try:   # one bad note never costs another
            recorded += _record(entry, waited=True)
        except Exception:   # health: allow BLE001 -- fail open: the other notes are still recorded
            logger.warning("blackbox: a note that waited could not be recorded whole", exc_info=True)
    return recorded


def _removed_finding(mark: dict[str, str]) -> dict[str, Any]:
    agent = mark.get("BLACKBOX_AGENT", "")
    if mark.get("BLACKBOX_BROKEN") == "1":   # the hook let a call pass because Blackbox did not work there
        title, advice = "Blackbox did not work for an agent's action, and the note saying so is missing", (
            "An agent's hook let an action pass because Blackbox's check crashed on this computer, also on a plain call. "
            "The system journal kept that it happened; the hook's note for the dashboard was never written or was "
            "removed. Run `blackbox status`, update or reinstall Blackbox, and look at what that agent did around this time.")
    elif mark.get("BLACKBOX_SPOOL_ID") == UNSPOOLED:   # the hook could not write its file (spool full, disk full)
        title, advice = "A refused action was recorded from the system journal only", (
            "While Blackbox's dashboard was not running, an agent was refused an action and its hook could not keep the "
            "details; the system journal kept that it happened.")
    else:
        title, advice = "A record of a refused action was removed before Blackbox read it", (
            "While Blackbox's dashboard was not running, an agent was refused an action; the note the hook left for "
            "the dashboard was deleted before it was read. Something on this computer removed it: look at what that "
            "agent did around this time.")
    return {"identifier": REMOVED_ID, "category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only",
            "title": title, "matched": "hook-record-removed", "advice": advice,
            "tool_name": mark.get("BLACKBOX_TOOL", "")[:120], "confirmed": False,
            "evidence": f"{agent} {mark.get('BLACKBOX_EVENT', '')} {mark.get('BLACKBOX_TOOL', '')}".strip()[:300],
            "fields": {"agent": agent[:80], "session": mark.get("BLACKBOX_SESSION", "")[:200]}}


def _record_removed(mark: dict[str, str]) -> None:
    agent = mark.get("BLACKBOX_AGENT", "")
    audit_id = agent if agent in BY_ID else "agent-sandbox"
    from .... import audit   # late: only the observer's look asks
    audit.record_for(audit_id, event=REMOVED_EVENT, findings=[_removed_finding(mark)],
                     detail={"decision": "flag", "spool_id": mark.get("BLACKBOX_SPOOL_ID", "")[:80]})


def _record_removed_more(marks: list[dict[str, str]]) -> None:
    """One HIGH finding for every removed-record mark past :data:`MAX_REMOVED_FINDINGS` in one look."""
    from .... import audit   # late: only the observer's look asks
    agents = sorted({mark.get("BLACKBOX_AGENT", "")[:80] for mark in marks} - {""})[:10]
    audit.record_for("agent-sandbox", event=REMOVED_EVENT, findings=[{
        "identifier": REMOVED_ID, "category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only",
        "title": "Many more refused-action marks name records that are gone",
        "matched": "hook-record-removed", "confirmed": False,
        "evidence": f"{len(marks)} more marks in one look ({', '.join(agents) or 'no agent named'})",
        "advice": ("Beyond the ones listed one by one, the system journal held many more of Blackbox's refused-action "
                   "marks whose notes are gone. Something on this computer may have written them to bury a real one: "
                   "look at what the agents did around this time.")}],
        detail={"decision": "flag", "marks": len(marks)})


def _record_place_lost() -> None:
    """The journal place was set and is gone: the marks since it were skipped (could-not-tell, G1.2)."""
    from .... import audit   # late: only the observer's look asks
    audit.record_for("agent-sandbox", event=NOT_READ_EVENT, findings=[{
        "identifier": NOT_READ_ID, "category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only",
        "title": "Blackbox's place in the system journal was removed",
        "matched": "hook-journal-place-removed", "confirmed": False, "evidence": "the journal cursor is gone",
        "advice": ("Blackbox keeps its place in the system journal to read every refused-action mark. That place was "
                   "removed, so marks written since the last look were not read. Something on this computer may have "
                   "removed it to hide a refused action; Blackbox reads on from now.")}],
        detail={"decision": "flag", "place": "removed"})


def _record_not_read(count: int) -> None:
    """A full journal window is could-not-tell, never a complete read (LES-PENDING-6de9d4)."""
    from .... import audit   # late: only the observer's look asks
    audit.record_for("agent-sandbox", event=NOT_READ_EVENT, findings=[{
        "identifier": NOT_READ_ID, "category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only",
        "title": "Blackbox could not read every refused-action mark in the system journal",
        "matched": "hook-marks-not-read", "confirmed": False, "evidence": f"{count} marks in one look",
        "advice": ("The system journal held more of Blackbox's refused-action marks than one look reads. Something on this "
                   "computer may have written many of them to hide a real one; Blackbox reads on at its next look.")}],
        detail={"decision": "flag", "marks": count})


def _journal() -> list[dict[str, str]]:
    """The refusals' journal marks written since the last look ([] where there is no journal). The
    first look only sets the place: marks older than this install's first look are history (an
    upgrade must not report every earlier refusal as a removed record)."""
    from ...observe import platform   # late: the observer's OS seam
    first = not _cursor_path().exists()
    _cursor_path().parent.mkdir(parents=True, exist_ok=True)
    marks = platform.journal_marks(JOURNAL_TAG, str(_cursor_path()))
    if first and marks is not None and platform.look_cut_short(marks):
        _record_place_lost()   # the reader knows a place was set before and is gone (G1.2)
    # WHY not `or []` (review): an empty look cut short (the journal failed) is falsy, and turning it
    # into [] read a journal that could not be read as one with no marks.
    return [] if first or marks is None else marks


def replay() -> int:
    """Record every spooled event and report every refusal whose spooled record was removed; how
    many events were recorded. Fail-open: 0 on any error. Nothing without a Blackbox home."""
    if not constants.blackbox_home().is_dir():
        return 0
    recorded = 0
    with _lock:
        try:
            recorded = _replay()
        except Exception:   # health: allow BLE001 -- fail open: the observer's look goes on without the spool
            logger.warning("blackbox: the hook spool could not be replayed", exc_info=True)
        try:   # its own step, before the held calls: the notes may be the record of those
            recorded += _record_waited()
        except Exception:   # health: allow BLE001 -- fail open: they wait for the next look
            logger.warning("blackbox: the notes that wait to be checked could not be read", exc_info=True)
        try:   # its own step: a spool that can not be read never keeps a held call waiting
            _record_due()
        except Exception:   # health: allow BLE001 -- fail open: they stay held for the next look
            logger.warning("blackbox: the calls answered too late could not be recorded yet", exc_info=True)
    return recorded


def _replay() -> int:
    marks = _journal()   # read FIRST: the runner writes a file before its mark, so a mark's file is listed below
    state = read_json_object(_state_path()) or {}
    remembered = [name for name in state.get("replayed", []) if isinstance(name, str)][-MAX_REMEMBERED:]
    where = _open_folder()
    recorded, names = 0, []
    if where is not None:
        try:
            names = sorted(name for name in os.listdir(where) if _NAME.match(name))[:MAX_SPOOLED]
            for name in names:
                try:   # one bad note never ends the look: the marks read above are read only once
                    entry = _take(where, name)
                    recorded += bool(entry and not waiting.wait(name, entry) and _record(entry))
                except Exception:   # health: allow BLE001 -- fail open: the other notes and the marks are still recorded
                    logger.warning("blackbox: a spooled note could not be recorded whole", exc_info=True)
        finally:
            if isinstance(where, int):
                os.close(where)
    done = set(remembered) | {name.removesuffix(".json") for name in names}
    removed = [mark for mark in marks if mark.get("BLACKBOX_SPOOL_ID") not in done]
    for mark in removed[:MAX_REMOVED_FINDINGS]:
        _record_removed(mark)
    if removed[MAX_REMOVED_FINDINGS:]:
        _record_removed_more(removed[MAX_REMOVED_FINDINGS:])
    from ...observe import platform   # late: the observer's OS seam
    if len(marks) >= platform.JOURNAL_WINDOW or platform.look_cut_short(marks):
        _record_not_read(len(marks))
    if names:
        write_json_object(_state_path(), {"replayed": (remembered + [name.removesuffix(".json") for name in names])[-MAX_REMEMBERED:]},
                          what="the hook spool's replayed names")
    return recorded


__all__ = ["AWAY_MESSAGE", "MAX_REMOVED_FINDINGS", "NOT_READ_EVENT", "NOT_READ_ID", "REMOVED_EVENT", "REMOVED_ID", "folder", "replay", "take_note"]
