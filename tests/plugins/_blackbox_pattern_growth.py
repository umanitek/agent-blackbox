"""How the cost of one regular expression grows with its text (test support).

:func:`hostile_texts` builds, from a pattern's own parsed form, the long texts that make it work
hardest: long runs of everything it repeats, behind the words that lead there, each ended by a
character that keeps it from matching. :func:`steepest` runs the pattern on them at growing sizes
and returns the worst growth. A pattern whose cost follows the length of the text takes about four
times as long on four times the text; one that starts over for every character takes sixteen.

Usage (in a child process: a bad pattern can not be interrupted from inside)::

    growth = steepest(re.compile(r"a+b"), "search")
    growth.factor, growth.seconds, growth.text     # 15.9, 0.21, "'a' * n + '\\x01'"
"""

from __future__ import annotations

import dataclasses
import re
import time
from re import _constants as c  # type: ignore[attr-defined]
from re import _parser  # type: ignore[attr-defined]
from typing import Any, Callable, Iterator

#: Characters tried for a class: one of each kind a command, a script or a setting is written with.
ALPHABET = " \na\\/0-._='\":;,$(){}[]|&<>`*%@#~+!?^AZbx\t\r\x01é"
#: Texts are measured at this many characters, then at four times as many.
SIZE = 4096
#: CPU seconds at SIZE under which a pattern is already far below one step per pair of characters.
QUIET = 0.002
#: A growth this steep needs no second look.
CLEARLY_STEEP = 12.0
_ENDS = ("\x01", "", "\n!", "!\n!")
_CHARS_PER_CLASS = 9
#: Marks of a pattern's own text, tried two by two with the first of its units (``\\/`` again and again).
_MARKS, _PAIRED = "/'\"`{}[]$(=-<;:,@", 8
_SINGLE = (c.LITERAL, c.NOT_LITERAL, c.ANY, c.IN)
_REPEATS = (c.MAX_REPEAT, c.MIN_REPEAT, c.POSSESSIVE_REPEAT)


@dataclasses.dataclass(frozen=True)
class Growth:
    factor: float    # cost at 4n over cost at n (4 = follows the text)
    seconds: float   # CPU seconds at 4n
    text: str        # the recipe of the text


def _member(items: Any, char: str) -> bool:
    """Whether the parsed class *items* holds *char*."""
    found = negate = False
    for op, value in items:
        if op is c.NEGATE:
            negate = True
        elif op is c.LITERAL:
            found |= value == ord(char)
        elif op is c.RANGE:
            found |= value[0] <= ord(char) <= value[1]
        elif op is c.CATEGORY:
            kind = {c.CATEGORY_SPACE: char.isspace(), c.CATEGORY_DIGIT: char.isdigit(),
                    c.CATEGORY_WORD: char.isalnum() or char == "_"}
            positive = {c.CATEGORY_NOT_SPACE: c.CATEGORY_SPACE, c.CATEGORY_NOT_DIGIT: c.CATEGORY_DIGIT,
                        c.CATEGORY_NOT_WORD: c.CATEGORY_WORD}
            found |= kind[value] if value in kind else not kind[positive[value]]
    return found != negate


def _chars(op: Any, value: Any) -> list[str]:
    """Characters one single-character step of a pattern accepts."""
    if op is c.LITERAL:
        return [chr(value)]
    if op is c.NOT_LITERAL:
        return [char for char in ALPHABET if ord(char) != value]
    if op is c.ANY:
        return [char for char in ALPHABET if char != "\n"]
    members = [char for char in ALPHABET if _member(value, char)]
    return members or [chr(v if o is c.LITERAL else v[0]) for o, v in value if o in (c.LITERAL, c.RANGE)][:1]


def _example(nodes: Any, groups: dict[int, str]) -> str:
    """A short text the steps *nodes* accept (lookarounds aside)."""
    text = ""
    for op, value in nodes:
        if op in _SINGLE:
            text += (_chars(op, value) or [""])[0]
        elif op is c.BRANCH:
            text += _example(value[1][0], groups)
        elif op is c.SUBPATTERN:
            inner = _example(value[3], groups)
            groups[value[0]] = inner
            text += inner
        elif op is c.ATOMIC_GROUP:
            text += _example(value, groups)
        elif op in _REPEATS:
            text += _example(value[2], groups) * max(value[0], 0)
        elif op is c.GROUPREF:
            text += groups.get(value, "")
    return text


def _repeats(nodes: Any, before: str) -> Iterator[tuple[str, list[str]]]:
    """(the text that leads to a repeat, the units it repeats) for every repeat and every leading word."""
    for op, value in nodes:
        if op is c.BRANCH:
            for branch in value[1]:
                yield from _repeats(branch, before)
                yield before + _example(branch, {}), []
        elif op is c.SUBPATTERN:
            yield from _repeats(value[3], before)
        elif op is c.ATOMIC_GROUP:
            yield from _repeats(value, before)
        elif op in (c.ASSERT, c.ASSERT_NOT):
            yield from _repeats(value[1], before)
        elif op in _REPEATS:
            yield before, _units(value[2])
            yield from _repeats(value[2], before)
        before += _example([(op, value)], {})
    yield before, []


def _units(body: Any) -> list[str]:
    """What one turn of a repeat may read: single characters, or an example of each alternative."""
    if len(body) == 1 and body[0][0] in _SINGLE:
        return _chars(*body[0])[:_CHARS_PER_CLASS]
    if len(body) == 1 and body[0][0] is c.SUBPATTERN:
        return _units(body[0][1][3])
    if len(body) == 1 and body[0][0] is c.BRANCH:
        return [unit for branch in body[0][1][1] for unit in _units(branch)[:3]]
    return [unit for unit in (_example(body, {}),) if unit]


def hostile_texts(source: str, flags: int = 0) -> dict[str, Callable[[int], str]]:
    """Recipe → a function giving that text at about *n* characters."""
    texts: dict[str, Callable[[int], str]] = {}

    def add(lead: str, unit: str, end: str) -> None:
        if unit:
            texts.setdefault(f"{lead!r} + {unit!r} * n + {end!r}", lambda n: lead + unit * (n // len(unit) + 1) + end)

    pool: list[str] = []
    for lead, units in _repeats(_parser.parse(source, flags), ""):
        add("", lead, _ENDS[0])
        add("", lead + " ", _ENDS[0])
        for unit in units:
            pool += [unit] if unit not in pool else []
            for end in _ENDS:
                add(lead, unit, end)
            add("", lead + unit, _ENDS[0])
            add("", lead + unit * 8, _ENDS[0])
            add("", unit, _ENDS[0])
            add("\x01", unit, _ENDS[0])
    marks = list(dict.fromkeys([char for char in source if char in _MARKS] + ["\\"]))
    for first in (pool + marks)[:_PAIRED] + marks:
        for second in (pool + marks)[:_PAIRED] + marks:
            if first != second:
                add("", first + second, _ENDS[0])
    return texts


def _cost(pattern: Any, apply: str, text: str) -> float:
    """CPU seconds of one application, the best of two when it is long enough to matter."""
    best = float("inf")
    for _ in range(2):
        started = time.process_time()
        if apply == "finditer":
            for _match in pattern.finditer(text):
                pass
        else:
            getattr(pattern, apply)(text)
        best = min(best, time.process_time() - started)
        if best < QUIET or best > 0.5:
            break
    return best


def measured(pattern: Any, apply: str, texts: dict[str, Callable[[int], str]]) -> Iterator[Growth]:
    """The growth on each of *texts* that costs anything at all; a steep one stops at the smaller size."""
    for recipe, text in texts.items():
        small = 0.0
        for size in (64, 512, SIZE):   # up a ladder: a pattern that explodes is seen while it is still short
            small, previous = _cost(pattern, apply, text(size)), small
            if small > 0.25:
                yield Growth(small / max(previous, 1e-6) if previous else 99.0, small, recipe + f" at {size}")
                break
        else:
            if small >= QUIET:
                large = _cost(pattern, apply, text(SIZE * 4))
                yield Growth(large / small, large, recipe)


def worst(found: Iterator[Growth]) -> Growth:
    """The steepest of *found*, stopping at the first that is clearly steep (the rest need not be run)."""
    steepest_yet = Growth(0.0, 0.0, "")
    for each in found:
        steepest_yet = max(steepest_yet, each, key=lambda growth: growth.factor)
        if each.factor > CLEARLY_STEEP and each.seconds > QUIET * 10:
            break
    return steepest_yet


def steepest(pattern: Any, apply: str) -> Growth:
    """The worst growth of *pattern* — compiled, or what stands for one expression (``kernel.linear_search``) — on
    its hostile texts (a quiet pattern: factor 0)."""
    return worst(measured(pattern, apply, hostile_texts(pattern.pattern, getattr(pattern, "flags", 0) & ~re.DEBUG)))
