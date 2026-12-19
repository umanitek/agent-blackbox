"""The quoted strings of script code, found in one reading: where each can start and which quote closes it.

``(['"`])(…)\\1`` tried from every quote reads on for the closing one each time, and every escaped quote after an
opening is an opening too. :class:`Quotes` lists the quotes and the escapes once; each question is then a look-up.

Usage::

    list(literals(code, 4096))        # what stands between the quotes of each literal, one after the other
    first_join("'cron' + 'tab'", 1024)   # -> Join(start=0, end=14, left="cron", operator="+", right="tab")

Pure and deterministic.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from typing import Iterator, NamedTuple, Optional

_ESCAPE_OR_QUOTE = re.compile(r"""\\.|['"`]""", re.DOTALL)
_QUOTE = re.compile(r"""['"`]""")
#: A closing quote, the operator that joins two literals, an opening quote.
_JOINT = re.compile(r"""(['"`])\s*([+./])\s*(?=['"`])""")


class Join(NamedTuple):
    start: int
    end: int
    left: str
    operator: str
    right: str


class Quotes:
    """The quotes of *text* that can close a literal (not escaped), by kind, and its escapes, in order."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.closing: dict[str, list[int]] = {quote: [] for quote in "'\"`"}
        self.escapes: list[int] = []
        for found in _ESCAPE_OR_QUOTE.finditer(text):
            (self.closing[found.group(0)] if found.group(0) in self.closing else self.escapes).append(found.start())

    def end_of(self, start: int) -> int:
        """Where the literal that opens at *start* closes, -1 when nothing closes it."""
        ends = self.closing[self.text[start]]
        at = bisect_right(ends, start)
        return ends[at] if at < len(ends) else -1

    def read(self, start: int, end: int) -> int:
        """How many characters stand between the quotes at *start* and *end*, an escape counting as one."""
        return end - start - 1 - (bisect_left(self.escapes, end) - bisect_right(self.escapes, start))

    def start_of(self, end: int, limit: int) -> int:
        """The first quote from which the literal closing at *end* can be read on its line within *limit*, or -1."""
        quote, reach = self.text[end], max(0, end - 2 * limit - 1)
        ends = self.closing[quote]
        before = bisect_left(ends, end) - 1
        start = self.text.find(quote, max(reach, self.text.rfind("\n", reach, end) + 1, ends[before] if before >= 0 else 0), end)
        while start >= 0 and self.read(start, end) > limit:
            start = self.text.find(quote, start + 1, end)
        return start


def literals(text: str, limit: int) -> Iterator[str]:
    """What stands between the quotes of each literal of *text* of 1 to *limit* characters (it may span lines)."""
    quotes, opens = Quotes(text), _QUOTE.search(text)
    while opens:
        start, end = opens.start(), quotes.end_of(opens.start())
        whole = 1 <= quotes.read(start, end) <= limit
        if whole:
            yield text[start + 1:end]
        opens = _QUOTE.search(text, end + 1 if whole else start + 1)


def first_join(text: str, limit: int) -> Optional[Join]:
    """The first two literals joined by ``+``, ``.`` or ``/``, each on one line and of at most *limit* characters."""
    best, quotes = None, None
    for joint in _JOINT.finditer(text):
        if best and joint.start() - 2 * limit > best.start:   # no later literal reaches back to before the best one
            break
        quotes = quotes or Quotes(text)
        left_end, right = joint.start(), joint.end()
        ends = quotes.closing[joint.group(1)]
        at = bisect_left(ends, left_end)
        if at == len(ends) or ends[at] != left_end:   # an escaped quote closes nothing
            continue
        end = quotes.end_of(right)
        if end < 0 or quotes.read(right, end) > limit or text.find("\n", right, end) >= 0:
            continue
        start = quotes.start_of(left_end, limit)
        if start >= 0 and (best is None or start < best.start):
            best = Join(start, end + 1, text[start + 1:left_end], joint.group(2), text[right + 1:end])
    return best


__all__ = ["Join", "Quotes", "first_join", "literals"]
