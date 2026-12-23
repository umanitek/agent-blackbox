"""The quoted strings of script code, found in one reading: where each can start and which quote closes it.

``(['"`])(…)\\1`` tried from every quote reads on for the closing one each time, and every escaped quote after an
opening is an opening too. :class:`Quotes` lists the quotes and the escapes once; each question is then a look-up.

The shell's ANSI-C quoting (``$'…'``) is read here too, as bash decodes it (:func:`ansi_c_decoded`, BB-123): the lexer
asks it for each such word.

Usage::

    ansi_c_decoded(r"\x70kttyagent")   # -> "pkttyagent"
    list(literals(code, 4096))        # what stands between the quotes of each literal, one after the other
    first_join("'cron' + 'tab'", 1024)   # -> Join(start=0, end=14, left="cron", operator="+", right="tab")

Pure and deterministic.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from typing import Iterator, NamedTuple, Optional

#: The body of a ``$'…'`` up to its closing quote (an escaped ``\'`` does not close it).
_ANSI_C_BODY = re.compile(r"(?:\\.|[^'\\])*'", re.DOTALL)
#: One escape inside ``$'…'``: hex, ``\u`` / ``\U``, octal, ``\cX``, or any other character after the backslash.
_ANSI_C_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.?)|(.))", re.DOTALL)
#: bash's one-letter escapes; any other letter keeps its backslash (``\z`` is ``\z``, ``\x`` with no digit ``\x``).
_ANSI_C_LETTERS = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                   "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}

_ESCAPE_OR_QUOTE = re.compile(r"""\\.|['"`]""", re.DOTALL)
_QUOTE = re.compile(r"""['"`]""")
#: A closing quote, the operator that joins two literals, an opening quote.
_JOINT = re.compile(r"""(['"`])\s*([+./])\s*(?=['"`])""")



def ansi_c_end(text: str, start: int) -> int:
    """The index of the ``'`` that closes a ``$'…'`` whose body starts at *start*, or -1 (it never closes)."""
    found = _ANSI_C_BODY.match(text, start)
    return found.end() - 1 if found else -1


def ansi_c_decoded(body: str) -> Optional[str]:
    """*body* (what stands between ``$'`` and its closing ``'``) as bash decodes it, or None when it can not be read as
    text: a ``\\u`` / ``\\U`` naming a surrogate (one past Unicode is kept as written), a ``\\c`` with nothing or no ASCII character after it, bytes that are not UTF-8.
    Bytes from ``\\xHH`` and octal escapes are read together as UTF-8 (a UTF-8 terminal's reading), and a NUL ends the
    string, as it does in bash (``read -d $'\\0'`` is ``read -d ''``)."""
    out, at = bytearray(), 0
    try:
        for escape in _ANSI_C_ESCAPE.finditer(body):
            out += body[at:escape.start()].encode("utf-8")
            at = escape.end()
            hexa, small, big, octal, control, other = escape.groups()
            if hexa or octal:
                out.append(int(hexa, 16) if hexa else int(octal, 8) & 0xFF)
            elif small or big:
                point = int(small or big, 16)   # past Unicode: kept as written, as bash leaves it; a surrogate raises
                out += (escape.group(0) if point > 0x10FFFF else chr(point)).encode("utf-8")
            elif control is not None:
                if not control or not control.isascii():   # none, or past ASCII (``\\cß`` uppers to two)
                    return None
                out.append(0x7F if control == "?" else ord(control.upper()) & 0x1F)
            else:
                out += _ANSI_C_LETTERS.get(other, "\\" + other).encode("utf-8")
        out += body[at:].encode("utf-8")
        return bytes(out).split(b"\0", 1)[0].decode("utf-8")
    except (UnicodeError, ValueError, OverflowError):
        return None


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


__all__ = ["Join", "Quotes", "ansi_c_decoded", "ansi_c_end", "first_join", "literals"]
