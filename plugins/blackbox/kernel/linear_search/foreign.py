"""A pattern somebody else wrote (``pkill -f PATTERN``, ``awk '/PATTERN/'``), run only when it is cheap.

Python's ``re`` has no time limit, and a short pattern can take longer than any hook may. Its cost on a text of a
known length is worked out from its parsed form first (:func:`steps`), and one :class:`Reader` spends one budget over
all the patterns of a command.

Usage::

    reader = Reader()
    reader.matches("hermes.*dashboard", "python3 hermes blackbox dashboard")   # -> True
    reader.matches("(a+)+$", text)                                             # -> None: too costly, not read
"""

from __future__ import annotations

import re
from re import _constants as _c, _parser  # type: ignore[attr-defined]
from typing import Any

#: Steps of the matcher one command's patterns may take in all (well under a second).
MAX_STEPS = 50_000_000
_REPEATS = (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT)
_SINGLE = (_c.LITERAL, _c.NOT_LITERAL, _c.ANY, _c.IN)


def _ways(nodes: Any, length: int) -> int:
    """In how many ways the steps *nodes* can be laid over a text of *length* characters (an upper bound)."""
    ways = 1
    for op, value in nodes:
        if op in _REPEATS:
            turns = min(value[1], length)
            single = len(value[2]) == 1 and value[2][0][0] in _SINGLE
            ways *= max(1, turns - min(value[0], turns) + 1) if single or turns < 2 else (_ways(value[2], length) + 1) ** min(turns, 40)
        elif op is _c.BRANCH:
            ways *= sum(_ways(branch, length) for branch in value[1])
        elif op is _c.SUBPATTERN:
            ways *= _ways(value[3], length)
        elif op is _c.ATOMIC_GROUP:
            ways *= _ways(value, length)
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            ways *= _ways(value[1], length)
        elif op is _c.GROUPREF_EXISTS:
            ways *= _ways(value[1], length) + _ways(value[2] or [], length)
        ways = min(ways, MAX_STEPS + 1)
    return ways


def steps(pattern: str, length: int) -> int:
    """An upper bound of the matcher's steps for *pattern* on a text of *length* characters. Raises ``re.error``."""
    return (length + 1) * _ways(_parser.parse(pattern), length)


class Reader:
    """Runs the patterns of one command within one budget of :data:`MAX_STEPS`."""

    def __init__(self) -> None:
        self.left = MAX_STEPS

    def matches(self, pattern: str, text: str, *, whole: bool = False, folds: bool = False) -> bool | None:
        """Whether *pattern* matches in *text* (*whole*: all of it; *folds*: any letter case); None when reading it
        would cost too much. Raises ``re.error`` for text that is not a pattern."""
        self.left -= len(pattern) + steps(pattern, len(text))
        if self.left < 0:
            return None
        compiled = re.compile(pattern, re.IGNORECASE if folds else 0)
        return bool(compiled.fullmatch(text) if whole else compiled.search(text))


__all__ = ["MAX_STEPS", "Reader", "steps"]
