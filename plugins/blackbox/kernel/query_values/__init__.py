"""Reading the values a caller wrote in a request's query (``?cursor=40``): never trusted, so a value that is not
what the parameter takes is refused with the parameter's name, never read as something else.

Usage::

    page_offset(query.get("cursor"))      # 0 when absent; the whole number of ASCII digits; BadQueryValue otherwise
    whole_value(query.get("limit"), "limit")              # None when absent; the ASCII digits' number; BadQueryValue
    finite_number(query.get("wait"), "wait")              # 0.0 when absent; a finite number; BadQueryValue otherwise
    finite_numbers(query, "limit", "wait")                # {"limit": 20.0, "wait": 0.0}; refused at the first bad one

    try:
        offset = page_offset(cursor)
    except BadQueryValue as bad:          # a ValueError naming the parameter it refused
        return answers.error(request, 400, "invalid_request", str(bad), param=bad.param)

WHY ASCII digits and not ``str.isdigit``: ``"²".isdigit()`` is True but ``int("²")`` raises, so a check by
``isdigit`` lets through a value its own ``int`` then fails on. WHY a ceiling: ``int`` refuses text past 4,300
digits, so a longer cursor is read as :data:`CEILING` (``kernel.whole_numbers``), past every page, and answered.
WHY finite: ``float("nan")`` and ``"inf"`` parse; a NaN wait never reaches a long-poll's deadline (a thread spun on a
GET any page or agent can send) and ``int(inf)`` raises, so a number that is not finite is refused like text.
Standard library only, like the rest of the kernel.
"""

from __future__ import annotations

import math
import re
from typing import Mapping, Optional

from ..whole_numbers import whole_number

#: A number as a caller writes one: ASCII digits, a point and an exponent, NO sign: every number a route reads is a
#: count, a wait or an epoch time, none negative, so a sign is refused, never clamped. WHY not ``float`` alone: it
#: also reads Arabic-Indic digits, ``1_000`` and surrounding spaces, spellings no caller writes (as the cursor rule).
#: ``nan`` and ``inf`` match so they are refused as not finite.
_NUMBER = re.compile(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?|(?:nan|inf|infinity)", re.IGNORECASE)
#: The largest number a cursor is read as (a longer one is this): past every offset and sequence.
CEILING = 2 ** 63 - 1


class BadQueryValue(ValueError):
    """A query value the parameter does not take. ``param`` names the parameter (the error envelope's ``param``)."""

    def __init__(self, param: str, message: str) -> None:
        super().__init__(message)
        self.param = param


def page_offset(cursor: Optional[str], param: str = "cursor") -> int:
    """A page cursor as its whole number: 0 when *cursor* is None or "" (the first page), the number when it is ASCII
    digits (what a previous page answered). Raises :class:`BadQueryValue` naming *param* for anything else."""
    found = _whole(cursor, param, f"{param} is a cursor a previous page answered (digits 0-9)")
    return 0 if found is None else found


def whole_value(text: Optional[str], param: str) -> Optional[int]:
    """*text* as a whole number: None when it is None or "" (the parameter left out: the caller's default), the number
    when it is ASCII digits (at most :data:`CEILING`). Raises :class:`BadQueryValue` naming *param* for anything else:
    a sign, a fraction, a word, ``²``, another script's digits. The caller checks its own range."""
    return _whole(text, param, f"{param} is a whole number (digits 0-9)")


def _whole(text: Optional[str], param: str, refusal: str) -> Optional[int]:
    if not text:
        return None
    found = whole_number(text, CEILING) if text.isascii() else None
    if found is None:
        raise BadQueryValue(param, refusal)
    return found


def finite_number(text: Optional[str], param: str) -> float:
    """*text* as a finite number, never negative: 0.0 when it is None or "" (the parameter left out), the number when
    it is an ASCII number with no sign (:data:`_NUMBER`) and finite. Raises :class:`BadQueryValue` naming *param* for
    anything else: a sign, text, ``nan``, ``inf``, an overflow (``1e999``), another script's digits, ``1_000`` or
    spaces."""
    if not text:
        return 0.0
    number = float(text) if _NUMBER.fullmatch(text) else math.nan
    if not math.isfinite(number):
        raise BadQueryValue(param, f"{param} is a finite number, 0 or more, with no sign")
    return number


def finite_numbers(query: Mapping[str, str], *names: str) -> dict[str, float]:
    """The query's *names*, each as :func:`finite_number` reads it (0.0 when absent). Raises :class:`BadQueryValue`
    naming the first that is not a finite number."""
    return {name: finite_number(query.get(name), name) for name in names}


__all__ = ["CEILING", "BadQueryValue", "finite_number", "finite_numbers", "page_offset", "whole_value"]
