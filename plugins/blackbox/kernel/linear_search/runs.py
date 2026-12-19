"""A pattern that can start at many places of one unbroken run of characters, searched from the first one only.

``\\beyJ[\\w-]{8,}\\.eyJ…`` (a signed web token) can start after every ``-`` of a long run. When the first start
finds no ``.eyJ`` at the end of the run, no later start in that run does either, yet a regular expression tries
them all. :class:`FirstInRun` looks for what must follow the run first, then goes back to the run's first start:
it finds what the plain pattern finds, in time that follows the text.

Usage::

    JWT = FirstInRun(r"\\beyJ[A-Za-z0-9_-]{8,}" + REST, run=r"[A-Za-z0-9_-]", rest=REST)
    JWT.sub("[REDACTED_JWT]", text); JWT.search(text); JWT.finditer(text); JWT.pattern   # as a compiled pattern
"""

from __future__ import annotations

import re
from typing import Iterator


class FirstInRun:
    """The pattern *whole* = a start, the rest of a run of the class *run*, then *rest* (which begins outside the run)."""

    def __init__(self, whole: str, *, run: str, rest: str) -> None:
        self.pattern = whole
        self.whole, self.rest = re.compile(whole), re.compile(f"(?<={run}){rest}")
        self.run = re.compile(run)

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        at = 0
        while rest := self.rest.search(text, at):
            start = rest.start()
            while start > at and self.run.match(text, start - 1):
                start -= 1
            found = self.whole.search(text, start, rest.end())
            if found:
                yield found
            at = found.end() if found else rest.start() + 1

    def search(self, text: str) -> re.Match[str] | None:
        return next(self.finditer(text), None)

    def sub(self, replacement: str, text: str) -> str:
        """*text* with each match replaced by *replacement*, taken literally."""
        out, at = [], 0
        for found in self.finditer(text):
            out += [text[at:found.start()], replacement]
            at = found.end()
        return "".join([*out, text[at:]])


__all__ = ["FirstInRun"]
