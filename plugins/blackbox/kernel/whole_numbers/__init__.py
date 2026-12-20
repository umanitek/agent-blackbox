"""Numbers read out of text someone else wrote: total, bounded, and said plainly when there is none.

``int()`` is not total on such text: it refuses decimal text past 4,300 digits, and it refuses
characters ``str.isdigit()`` accepts (``²``, ``①``). A parser that raised there ended the check it
served, and every finding of that check was lost. These answer for every text:

* :func:`whole_number` — the value, capped at a ceiling the caller names, or None for "no number here";
* :func:`plain_digits` — the digits themselves in one spelling, however many there are;
* :func:`load_json` — ``json.loads`` for a document whose numbers may be of any length.

Usage::

    whole_number("0080", 65_536)          # 80
    whole_number("9" * 5000, 65_536)      # 65536: the ceiling, so ``> limit`` still holds
    whole_number("²", 65_536)             # None: no number; the caller decides what that means
    plain_digits("٠٠١٢")                  # "12"
"""

from __future__ import annotations

import json
import unicodedata
from typing import Any, Optional

#: The longest number JSON text is read exactly; a longer one is read as JavaScript reads it (a float).
_EXACT_JSON_DIGITS = 4000


def plain_digits(text: str) -> Optional[str]:
    """The decimal number *text* writes, in ASCII digits without leading zeros (``"0"`` for zero), or
    None when *text* is anything but decimal digits (of any script, as ``int()`` reads them)."""
    if not isinstance(text, str) or not text.isdecimal():
        return None
    digits = text if text.isascii() else "".join(str(unicodedata.decimal(char)) for char in text)
    return digits.lstrip("0") or "0"


def whole_number(text: str, ceiling: int) -> Optional[int]:
    """The number the decimal digits *text* spell, at most *ceiling* (a larger one, however long, IS
    *ceiling*: a comparison against any smaller number keeps its answer), or None when *text* is no
    decimal number. No sign, no spaces: the caller reads those."""
    digits = plain_digits(text)
    if digits is None:
        return None
    return ceiling if len(digits) > len(str(ceiling)) else min(int(digits), ceiling)


def _json_int(digits: str) -> int | float:
    return int(digits) if len(digits) <= _EXACT_JSON_DIGITS else float(digits)


def load_json(text: str) -> Any:
    """``json.loads(text)`` that a long number does not stop: one past ``int()``'s limit is read as a
    float (infinity when it is too large), as the JavaScript tools that read the same document do.
    Raises ``ValueError`` when *text* is not JSON and ``RecursionError`` when it is nested too deep."""
    return json.loads(text, parse_int=_json_int)


__all__ = ["load_json", "plain_digits", "whole_number"]
