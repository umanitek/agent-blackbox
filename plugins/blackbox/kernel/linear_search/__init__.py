"""Is this word followed by that one in the same stretch of text? Answered in time that follows the text.

``\\bxattr\\b[^|;&\\n]*\\s-d`` reads well, but as one regular expression it starts over at every
``xattr`` and reads to the end of the stretch each time, so a text that repeats the first word costs
its length squared. A :class:`Chain` finds each step on its own, from the last one back, and joins
them by position: every character is read a fixed number of times. It finds exactly what the single
expression finds (as a yes or no).

Usage::

    MARK = Chain(r"\\bxattr\\b", r"[^|;&\\n]", r"\\s-\\w*[dcw]", flags=re.IGNORECASE)   # step, between, step…
    MARK.search("xattr -d com.apple.quarantine x")    # -> True
    EITHER = AnyOf(r"\\bvisudo\\b", MARK)               # Composite: plain patterns and chains together
    EITHER.pattern                                    # the one expression it stands for

A step must itself be cheap wherever it starts: begin it with a literal, not with a repeat. Pure.

Also here: :class:`FirstInRun` (``runs.py``) and :mod:`.foreign` (a pattern an agent wrote, run within a budget).
"""

from __future__ import annotations

import re
from bisect import bisect_left
from typing import Iterator

from . import foreign
from .runs import FirstInRun


def _outside(between: str) -> str:
    """The class of the characters NOT in the class *between* (``[^;\\n]`` → ``[;\\n]``, ``\\S`` → ``\\s``)."""
    if between.startswith("[^"):
        return "[" + between[2:]
    return "[^" + between[1:] if between.startswith("[") else between.swapcase()


def _each(step: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
    """Every place *step* matches, the overlapping ones too."""
    found = step.search(text)
    while found:
        yield found
        found = step.search(text, found.start() + 1)


class Chain:
    """``step between* step between* step``: each step reached from the one before over characters of the
    class *between* only (a bracket class, or ``\\w`` / ``\\S``)."""

    def __init__(self, *parts: str, flags: int = 0) -> None:
        if len(parts) < 3 or not len(parts) % 2:
            raise ValueError("a chain is step, between, step, …")
        self.pattern = "".join(f"(?:{part})" if not at % 2 else f"{part}*" for at, part in enumerate(parts))
        self.steps = tuple(re.compile(part, flags) for part in parts[::2])
        self.breaks = tuple(re.compile(_outside(part), flags) for part in parts[1::2])

    def search(self, text: str) -> bool:
        """True when *text* holds the whole chain."""
        if not all(step.search(text) for step in self.steps):   # nearly every text ends here
            return False
        good = [found.start() for found in _each(self.steps[-1], text)]   # where the rest of the chain can start
        for step, stop in zip(reversed(self.steps[:-1]), reversed(self.breaks)):
            stops = [found.start() for found in stop.finditer(text)]
            good = [found.start() for found in _each(step, text) if _reaches(found.end(), good, stops)]
        return bool(good)


def _reaches(start: int, good: list[int], stops: list[int]) -> bool:
    """Whether a position of *good* follows *start* with none of *stops* in between (both lists sorted)."""
    at, stop = bisect_left(good, start), bisect_left(stops, start)
    return at < len(good) and (stop == len(stops) or good[at] <= stops[stop])


class AnyOf:
    """One of several: plain patterns (as text) and :class:`Chain` objects, all read with the same *flags*."""

    def __init__(self, *parts: str | Chain, flags: int = 0) -> None:
        self.plain = re.compile("|".join(part for part in parts if isinstance(part, str)) or "(?!)", flags)
        self.chains = tuple(part for part in parts if isinstance(part, Chain))
        self.pattern = "|".join(part if isinstance(part, str) else part.pattern for part in parts)

    def search(self, text: str) -> bool:
        """True when *text* holds any of them."""
        return bool(self.plain.search(text)) or any(chain.search(text) for chain in self.chains)


__all__ = ["AnyOf", "Chain", "FirstInRun", "foreign"]
