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

* nothing in a spooled file is trusted: each event is judged again here by the same checks
  (``events.judge``) and only the decision the agent was TOLD and the mode it was made in are kept from
  the file — a refusal stays a refusal ("allowed then, refused now" is recorded as too late: the action
  ran), and the mode of NOW changes neither what refused it nor what was let pass (:func:`_mode`); a mode
  that would not have refused what was refused is not believed (:func:`_judged`). A forged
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
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from ....kernel import action_context, constants
from ....kernel.agent_hosts import BY_ID, DECISION_TOO_LATE
from ....kernel.bounded_files import read_json_object, write_json_object
from ....kernel.config import Mode
from ..judge_here import JOURNAL_TAG, MAX_SPOOLED, MAX_SPOOLED_BYTES, NOT_CHECKED_IN_TIME, UNSPOOLED

if TYPE_CHECKING:
    from .. import events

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


def _mode(entry: dict[str, Any], refused: bool) -> str:
    """The mode a spooled event is judged again in: the one it was decided in. WHY (BB-356, BB-289): judged in the mode
    of now, a refusal made in Block named no reason once the person had switched to Audit, so it never reached the
    protection log; and a call Audit let pass was told, in Block, as one Blackbox could not stop in time.
    No mode in the note (an older hook's, or a call not checked in time): a refusal is read as Block's, so what was found
    in it is named; anything else in the mode of now ("")."""
    said = entry.get("mode")
    if said in list(Mode):   # the note is the agent's to write: one of the two modes, or nothing
        return str(said)
    return Mode.BLOCK.value if refused else ""


def _judged(entry: dict[str, Any], refused: bool) -> Optional[events.Judged]:
    """A spooled event judged again, in the mode it was decided in; None when there is nothing to record.

    WHY a *refused* one that mode lets pass is judged once more in Block: the note is the agent's to write, and one word
    changed in it ("block" to "audit") would take its refusal off the protection log. No mode refuses less than Audit, so the
    note's mode was not the one it was refused in. The second judgement goes without the call's id, or it is
    taken for the call just answered and nothing is recorded; the row keeps the id.
    Judged as the hook judged it (``judge_here``): the call ended long ago, so the person is never asked to allow it."""
    from .. import events   # late: events imports the guard
    body, mode = entry["body"], _mode(entry, refused)
    with action_context.decided_in(mode):
        _answer, judged = events.judge_here(body)
    if judged is None or judged.blocked or not refused or mode == Mode.BLOCK.value:
        return judged
    with action_context.decided_in(Mode.BLOCK.value):
        _answer, again = events.judge_here({**body, "tool_call_id": ""})
    return judged if again is None else replace(again, event={**again.event, "tool_call_id": judged.event["tool_call_id"]})


def _record(entry: dict[str, Any]) -> bool:
    """Judge a spooled event again, in the mode it was decided in, and record it with the decision the agent was told."""
    from .. import events   # late: events imports the guard
    if "broken" in entry:   # WHY dropped: any process that can write the spool can write one, and the HIGH it would raise
        # mutes that hour's real alert for the same cause. The hook's own news comes over its proven connection instead.
        logger.warning("blackbox: a spooled note claiming Blackbox does not work was dropped: only the hook's own connection carries that")
        return False
    refused = entry.get("late") is True or entry.get("decided") == "block"
    try:
        judged = _judged(entry, refused)
    except ValueError:
        return False   # not an event: nothing to record
    if judged is None:
        return False
    if refused:
        message = NOT_CHECKED_IN_TIME if entry.get("late") is True else str(judged.verdict.get("message") or AWAY_MESSAGE)
        judged = replace(judged, verdict={**judged.verdict, "decision": "block", "message": message}, blocked=True, decision="block")
    elif judged.blocked:   # allowed then (the judgement did not refuse it), refused now: the action ran
        judged = replace(judged, decision=DECISION_TOO_LATE)
    events.bookkeep(judged)
    return True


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
    try:
        with _lock:
            return _replay()
    except Exception:   # health: allow BLE001 -- fail open: the observer's look goes on without the spool
        logger.warning("blackbox: the hook spool could not be replayed", exc_info=True)
        return 0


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
                entry = _take(where, name)
                recorded += bool(entry and _record(entry))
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
