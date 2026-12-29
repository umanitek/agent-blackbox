"""Blackbox's own refusal marks in the person's system journal, read with ``journalctl``
(:func:`journal_marks`; DOM-006 N12.12). Moved from the Linux observer's package entry (no behaviour
change); the entry re-exports every name here.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

from .....kernel.bounded_files import atomic_write
from ..journal_look import cut_short


#: The identifier of the journal entry that says a place was set (never a refusal mark's identifier,
#: so the spool never reads it as one), and journald's socket.
PLACED_TAG, JOURNAL_SOCKET = "blackbox-hook-place", "/run/systemd/journal/socket"
def _send_placed() -> bool:
    """One placement entry to the person's journal over journald's native socket; False when it can
    not be sent (no journald here)."""
    if not os.path.exists(JOURNAL_SOCKET):
        return False
    lines = f"MESSAGE=Blackbox set its place in this journal\nSYSLOG_IDENTIFIER={PLACED_TAG}\nPRIORITY=6\n"
    try:
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
            journal.settimeout(0.5)
            journal.sendto(lines.encode(), JOURNAL_SOCKET)
    except OSError:
        return False
    return True


def _log_placed(known: bool | None = None) -> None:
    """Logs that the place is set when the person's journal does not show it (*known*: what the
    journal was already asked). WHY each look asks (review FIX FIRSTs on 41c89d1e42 and daa355f4e4): a
    note beside the cursor could be removed WITH it, and the entry itself can vanish on its own
    (journald's rotation and vacuum, sped up by a flood; a volatile journal at every reboot). The
    journal is root's to keep: nothing an agent runs as the person can remove an entry from it."""
    if not os.path.exists(JOURNAL_SOCKET):
        return   # no journald to log to: nothing to ask either
    if (known if known is not None else _placed_before()) is False:
        _send_placed()


def _placed_before() -> bool | None:
    """Whether the person's journal says a place was set before (a :data:`PLACED_TAG` entry from
    journald's native protocol); None when the journal can not be read."""
    try:
        done = subprocess.run(["journalctl", "--user", "--quiet", "--no-pager", "--output=json", f"--identifier={PLACED_TAG}",
                               "_TRANSPORT=journal", "--lines=1"], capture_output=True, text=True, timeout=JOURNAL_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(done.stdout.strip()) if done.returncode == 0 else None


def _place_cursor_at_end(cursor_file: str) -> list[dict[str, str]] | None:
    """Writes the cursor of the newest entry in the person's journal (of any kind) to *cursor_file*:
    [] once placed (or when the journal is empty), None when the journal can not be read."""
    try:
        done = subprocess.run(["journalctl", "--user", "--quiet", "--no-pager", "--output=json", "--lines=1"],
                              capture_output=True, text=True, timeout=JOURNAL_SECONDS, check=False)
    except FileNotFoundError:
        raise   # no journalctl: the caller says "no journal", never "could not read it"
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    for line in done.stdout.splitlines()[-1:]:
        try:
            cursor = json.loads(line).get("__CURSOR")
        except (ValueError, AttributeError):
            return None
        if isinstance(cursor, str) and cursor:
            atomic_write(Path(cursor_file), cursor, mode=0o600)
    return []


#: One ``journalctl`` page of marks, the most pages one look reads, and how long the whole look may
#: take. WHY pages (DOM-006 N12.12, the manager's order): a single 500-mark read let a flood of 500
#: forged marks at every look keep a real one out of reach for good; a look now reads on from the
#: cursor until a short page, and only a look that reaches the last page is could-not-tell.
MAX_JOURNAL_MARKS, MAX_JOURNAL_PAGES, JOURNAL_SECONDS = 500, 20, 10.0
_JOURNAL_FIELD = re.compile(r"^(?:BLACKBOX_[A-Z_]{1,40}|_PID|_SYSTEMD_USER_UNIT|_SYSTEMD_CGROUP|__REALTIME_TIMESTAMP)$")


def _first_look(cursor_file: str) -> list[dict[str, str]] | None:
    """A look with no cursor: sets the place at the journal's end. [] for a first place ever; a look cut
    short when a place was set before and is gone (the marks since it were skipped: G1.2, review FIX
    FIRST on 41c89d1e42), and when the journal or its history could not be read (LES-159: unknown takes
    the protective branch, review nit on 78626d30d5); None only with no journalctl at all."""
    try:
        placed = _place_cursor_at_end(cursor_file)
    except FileNotFoundError:
        return None   # no journalctl on this machine: no journal here
    if placed is None:   # the journal is there and did not answer
        return cut_short([])
    removed = _placed_before()
    if os.path.exists(cursor_file):
        _log_placed(known=removed)
    return placed if removed is False else cut_short([])


def journal_marks(tag: str, cursor_file: str) -> list[dict[str, str]] | None:
    """The person's journal entries tagged *tag* written since the last call that used *cursor_file*
    (``journalctl --cursor-file`` keeps the place), oldest first, each as its ``BLACKBOX_*`` fields
    and the journal's own trusted ones (``_PID``, the unit, the time); None when the journal can
    not be read here. It reads page after page of :data:`MAX_JOURNAL_MARKS` from the cursor until a
    page comes back short, at most :data:`MAX_JOURNAL_PAGES` pages in :data:`JOURNAL_SECONDS` in all:
    a call that returns the whole window may have left more after them (could-not-tell, DOM-006
    N12.12); the next call goes on from the cursor. A page that fails or times out after the first
    ends the look with the pages already read (the cursor has moved past only those), marked
    :func:`..journal_look.cut_short` so the caller reports it could-not-tell too; so does a FIRST page
    that fails (review): None is only "no journalctl on this machine".

    Only marks written over journald's native protocol (``_TRANSPORT=journal``) are asked for: the
    runner writes nothing else, so ``logger -t blackbox-hook`` and ``systemd-cat`` lines (any process
    of the person can send them) are never read and never fill the window. WHY no stricter filter:
    no trusted field proves the runner wrote a mark — ``_CMDLINE`` is the writer's own argv and
    ``_EXE`` is the shared Python — so dropping marks on them could lose a real refusal (LES-154);
    a flood can only push a real mark to a later call, never past the cursor.

    With no cursor yet, the place is set at the end of the person's whole journal and nothing is
    returned (review: journalctl writes its cursor only after showing a matching entry, so with no
    mark yet every look was a "first" one and the first real refusal mark was read and dropped).
    When the journal says a place was set before (:func:`_log_placed`), the missing cursor was
    removed: the look is cut short (could-not-tell, G1.2)."""
    if not os.path.exists(cursor_file):
        return _first_look(cursor_file)
    _log_placed()   # an upgraded machine, or an entry the journal lost, is logged (again)
    deadline = time.monotonic() + JOURNAL_SECONDS
    marks: list[dict[str, str]] = []
    for page in range(MAX_JOURNAL_PAGES):
        try:
            shown = _journal_page(tag, cursor_file, deadline - time.monotonic())
        except FileNotFoundError:
            return None   # no journalctl on this machine: no journal here
        if shown is None:   # the journal is there and a page failed: the look ended early, could-not-tell
            return cut_short(marks)
        marks.extend(shown)
        if len(shown) < MAX_JOURNAL_MARKS:
            break
    return marks


def _journal_page(tag: str, cursor_file: str, seconds: float) -> list[dict[str, str]] | None:
    """The next page of marks after *cursor_file*'s place (which journalctl moves past them); None
    when it can not be read in *seconds*."""
    if seconds <= 0:
        return None
    try:
        done = subprocess.run(["journalctl", "--user", "--quiet", "--no-pager", "--output=json", f"--identifier={tag}", "_TRANSPORT=journal",
                               f"--cursor-file={cursor_file}", f"--lines={MAX_JOURNAL_MARKS}"],
                              capture_output=True, text=True, timeout=seconds, check=False)
    except FileNotFoundError:
        raise   # no journalctl: the caller says "no journal", never "could not read it"
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    marks = []
    for line in done.stdout.split("\n"):   # an entry's text may hold every other line break
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            marks.append({key: str(value)[:600] for key, value in entry.items() if _JOURNAL_FIELD.match(key) and isinstance(value, str)})
    return marks
