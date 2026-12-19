"""Whether one look at Blackbox's journal marks read everything up to the journal's end.

A reader that ends a look early (a page timed out or failed after full pages) hands back the marks it
read wrapped by :func:`cut_short`; the caller asks :func:`look_cut_short` and reports such a look as
could-not-tell, like a look that filled the window (verifier on the Linux paging, DOM-006 N12.12). A
plain list is a look that reached the end. Standard library only: every OS reader imports it.
"""

from __future__ import annotations


class _CutShort(list):
    """The marks of a look that ended before the journal's end (a list; only its type says so)."""


def cut_short(marks: list) -> list:
    """*marks* marked as a look that ended early."""
    return _CutShort(marks)


def look_cut_short(marks: object) -> bool:
    """True when *marks* came from a look that ended before the journal's end."""
    return isinstance(marks, _CutShort)


__all__ = ["cut_short", "look_cut_short"]
