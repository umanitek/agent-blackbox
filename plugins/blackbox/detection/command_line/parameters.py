"""A shell variable where it is used — ``$NAME``, ``${NAME<op>…}`` — found, and worked out as the shell does.

Split out of :mod:`..paths.shell_words` (which keeps what each variable of a line HOLDS). One :class:`Work` is spent
over a whole command: values put into values can double at every step (``b=$a$a; c=$b$b; …``), so a command that asks
for more than :data:`MAX_WORK` raises :class:`TooMuchToExpand`, and the call is refused as one that was not read in
full (:mod:`.unread`).

Usage::

    work = Work()
    put_in("${HOME%/}/x $b", value)          # value(match) -> text; groups: !, name, [index], operation, plain name
    expanded("/home/me/", "%/", work)        # -> "/home/me"

Pure and deterministic.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Callable

from ...kernel.whole_numbers import whole_number

#: The most characters read or written to work out one command's variables. An ordinary command takes thousands.
MAX_WORK = 20_000_000
_NAME, _PLAIN = r"\$\{(!?)([A-Za-z_][A-Za-z0-9_]*)", r"|\$([A-Za-z_][A-Za-z0-9_]*|[1-9])"
#: A variable where it is used: ``$NAME``, ``${NAME}``, ``${NAME<op>…}`` (every parameter-expansion
#: operator: defaults, substrings, pattern removal and replacement, case changes), ``${!NAME}``
#: (indirection) and ``${NAME[i]}`` (an array element).
_PARAMETER = re.compile(_NAME + r"(\[[^]]*\])?([^}]*)\}" + _PLAIN)
#: The same where no ``]`` with a ``}`` after it follows, and where no ``}`` follows (the same five groups).
_UNINDEXED = re.compile(_NAME + r"((?!))?([^}]*)\}" + _PLAIN)
_UNCLOSED = re.compile(_NAME + r"((?!))((?!))" + _PLAIN)


class TooMuchToExpand(ValueError):
    """The command's variables were not worked out in full."""


class Work:
    """The budget of one command."""

    def __init__(self) -> None:
        self.left = MAX_WORK

    def spend(self, characters: int) -> None:
        self.left -= characters
        if self.left < 0:
            raise TooMuchToExpand(f"more than {MAX_WORK} characters to expand")


def put_in(text: str, value: Callable[[re.Match[str]], str]) -> str:
    """*text* with each variable replaced by what *value* gives for it. WHY three patterns: a brace or an index that
    nothing closes was looked for up to the end of the text by every ``${`` before it."""
    closed = text.rfind("}") + 1
    indexed = text.rfind("]", 0, closed)
    out, at = [], 0
    for found in _PARAMETER.finditer(text, 0, closed) if indexed >= 0 else ():
        if found.start() > indexed:
            break
        out += [text[at:found.start()], value(found)]
        at = found.end()
    return "".join([*out, _UNINDEXED.sub(value, text[at:closed]), _UNCLOSED.sub(value, text[closed:])])


def _without_end(value: str, operation: str, work: Work) -> str:
    """*value* after ``#``, ``##``, ``%`` or ``%%``: the shortest (longest) start or end its pattern matches left out."""
    for marker, longest, strip_end in (("##", True, False), ("#", False, False), ("%%", True, True), ("%", False, True)):
        if operation.startswith(marker):
            pattern = operation[len(marker):]
            work.spend((len(value) + 1) ** 2 * (1 + pattern.count("*")) + len(pattern))
            cuts = range(len(value) + 1) if not longest else range(len(value), -1, -1)
            for cut in (sorted(cuts, reverse=not longest) if strip_end else cuts):
                piece = value[cut:] if strip_end else value[:cut]
                if fnmatch.fnmatchcase(piece, pattern or ""):
                    return value[:cut] if strip_end else value[cut:]
            return value
    return value


def _replaced(value: str, operation: str, work: Work) -> str:
    """*value* after ``/old/new`` (once) or ``//old/new`` (every one)."""
    every = operation.startswith("//")
    old, _, new = operation[2 if every else 1:].partition("/")
    if not every:
        return value.replace(old, new, 1) if old else value
    work.spend(len(value) + (value.count(old) if old else len(value) + 1) * len(new))
    return value.replace(old, new)


def expanded(value: str, operation: str, work: Work) -> str:
    """*value* after the parameter-expansion *operation* (``:0``, ``%/``, ``#x``, ``//a/b``, ``^^``,
    ``:-d``, ``:+w`` …), worked out as the shell does for the cases a path can use; an operation it
    does not know leaves *value* as it is (pentest 2026-12-03: ``${HOME:0}``, ``${HOME%/}`` …)."""
    work.spend(len(value) + len(operation))
    if not operation:
        return value
    if operation[0] == ":" and operation[1:2] in ("-", "=", "?"):
        return value or operation[2:]
    if operation[0] in ("-", "=", "?"):
        return value
    if operation[:2] == ":+" or operation[0] == "+":
        return operation.split("+", 1)[1] if value else ""
    if operation[0] == ":" and re.match(r"^:\s*\d+(?::\d+)?$", operation):
        start, _, length = operation[1:].strip().partition(":")
        first = whole_number(start, len(value)) or 0   # past the end is the end, however long the number
        return value[first:first + (whole_number(length, len(value)) or 0)] if length else value[first:]
    if operation[0] in "#%":
        return _without_end(value, operation, work)
    if operation.startswith("/"):
        return _replaced(value, operation, work)
    return {"^^": value.upper(), ",,": value.lower(), "^": value[:1].upper() + value[1:], ",": value[:1].lower() + value[1:]}.get(operation, value)


__all__ = ["MAX_WORK", "TooMuchToExpand", "Work", "expanded", "put_in"]
