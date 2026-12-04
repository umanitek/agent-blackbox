"""The parts of a long text a scan reads — ONE rule for every scanner (secrets, injection
phrases, network addresses), so padding never moves a payload out of all of them at once.

A scan's cost grows with the text, and some of its patterns come from the graph (untrusted), so
no scan reads an unbounded text in one go. It reads *windows*:

* a text up to two windows long is read whole, as one piece;
* a longer one is read window by window, each overlapping the one before by
  :data:`WINDOW_OVERLAP` characters (a key, a phrase or an address that straddles a boundary
  is whole in one of them), up to :data:`FULL_READ_CHARS`;
* past that, the first :data:`FULL_READ_CHARS` and the last window are read, and the middle is
  NOT. :func:`unread_chars` says how much, so the caller tells the person instead of calling
  the text clean (a check that did not read its input has not checked it).

WHY not head-and-tail only (security review 2026-12-03): the earlier rule read the first and
the last 50,000 characters, so a payload placed in the middle of a 110,000-character text was
never seen by any scanner.

A PHRASE scan (prompt injection) also reads each window as a person would
(:func:`readings`): compatibility letters folded to plain ones (fullwidth, mathematical and
enclosed alphabets), invisible characters removed (zero-width space and joiners, soft hyphen,
direction marks, variation selectors, tag characters) and Markdown emphasis marks dropped —
``i<ZWSP>gnore **previous** instructions`` reads as the phrase it shows.

Usage::

    from ..kernel import scan_windows
    for window in scan_windows.windows(text):
        ...
    for reading in scan_windows.readings(text):  # the windows, plus each one's plain reading when it differs
        ...
    missed = scan_windows.unread_chars(text)     # 0 when every character was read
    notes += scan_windows.unread_note(text)      # the sentence a verdict carries when some was not
"""

from __future__ import annotations

import re
import unicodedata

#: One window: the most text a pattern is run over at once.
WINDOW_CHARS = 50_000
#: How far a window reaches back into the one before it.
WINDOW_OVERLAP = 2_000
#: A text up to this long is read in full. About ten windows: the worst case stays well under a
#: second on the slowest scanner, and no ordinary tool call or page is longer.
FULL_READ_CHARS = 500_000
#: What a verdict says when a text was too long to read in full.
UNREAD_NOTE = "text not fully checked: it is too long, and part of its middle was not read"


def _head_starts(length: int, window: int) -> range:
    """Where the windows before the last one start, for a text *length* long."""
    step = max(1, window - WINDOW_OVERLAP)
    return range(0, min(length, FULL_READ_CHARS) - window, step)


def windows(text: str, window: int = WINDOW_CHARS) -> tuple[str, ...]:
    """*text* as the pieces a scan reads, in order; the last piece is always the text's end."""
    if len(text) <= 2 * window:
        return (text,)
    return (*(text[start:start + window] for start in _head_starts(len(text), window)), text[-window:])


#: Characters that show nothing: soft hyphen, zero-width and direction marks, word joiners,
#: variation selectors, the byte-order mark and the tag block.
_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]+")
#: Markdown emphasis: runs of ``*``, backticks and ``~`` anywhere, underscores at a word's edge
#: (``snake_case`` keeps its own).
_EMPHASIS = re.compile(r"[*`~]+|(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])")


def plain_reading(text: str) -> str:
    """*text* as it reads on screen (see the module doc); *text* itself when nothing changes."""
    plain = text if text.isascii() else _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return _EMPHASIS.sub("", plain)


def readings(text: str, window: int = WINDOW_CHARS) -> tuple[str, ...]:
    """What a phrase scan reads: every window of *text*, then the plain reading of each window
    that has one of its own."""
    parts = windows(text, window)
    return (*parts, *(plain for part, plain in ((part, plain_reading(part)) for part in parts) if plain != part))


def unread_chars(text: str, window: int = WINDOW_CHARS) -> int:
    """How many characters of *text* no window of :func:`windows` holds (0: all of it is read)."""
    if len(text) <= 2 * window:
        return 0
    starts = _head_starts(len(text), window)
    read_to = starts[-1] + window if len(starts) else 0
    return max(0, (len(text) - window) - read_to)


def unread_note(text: str, cut_at: int = 0) -> list[str]:
    """The note a verdict carries when part of *text* was not checked (an empty list when all of
    it was): its middle was past :data:`FULL_READ_CHARS`, or the caller's sender had already cut
    it to *cut_at* characters (a text exactly that long was longer before it arrived)."""
    if unread_chars(text) or (cut_at and len(text) >= cut_at):
        return [UNREAD_NOTE]
    return []
