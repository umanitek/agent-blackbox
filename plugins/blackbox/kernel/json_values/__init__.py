"""Reading numbers and lists out of JSON another component sent (a shield's endpoint, the system protection helper):
never trusted, so one malformed value drops the row it is in, never the whole answer.

Usage::

    json_list(value)                 # value when it is a JSON list (or a tuple, see there), else []
    json_map(value)                  # value when it is a JSON object, else {}
    whole(row.get("port"))           # a row's whole number; ValueError when it is not one
    moment(row.get("ts"))            # a row's time or real number; ValueError when it is not one
    moment_or(view.get("at"), None)  # a single record's time; the default when it is not one
    count(view.get("processes"))     # a single record's whole number; 0 when it is not one
    json_rows(lambda row: Record(port=whole(row.get("port"))), view.get("rows"))   # bad rows dropped and logged

Standard library only, like the rest of the kernel.
"""

from __future__ import annotations

import logging
import math
from typing import Any, Callable, Mapping, Optional

logger = logging.getLogger(__name__)


def json_list(value: Any) -> list:
    """*value* when it is a JSON list, else [] (what a shield or the helper sends is read, never trusted). A tuple is
    one too: a shield called in this process answers with its records' own tuples, which only become lists on the wire."""
    return list(value) if isinstance(value, tuple) else value if isinstance(value, list) else []


def json_map(value: Any) -> Mapping[str, Any]:   # *value* when it is a JSON object, else {}
    return value if isinstance(value, Mapping) else {}


def whole(value: Any) -> int:
    """A whole number a row carries (0 when it is left out or empty); ValueError when it is not one (a text, a list,
    a true or false, a NaN): the row is then dropped by :func:`json_rows`, never the whole read."""
    if value is None or value == "":
        return 0
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"not a whole number: {type(value).__name__}")
    try:
        return int(value)   # a float is cut to its whole part; "12" reads as 12; "x", NaN and inf raise
    except (OverflowError, TypeError) as bad:
        raise ValueError(str(bad)) from None


def moment(value: Any) -> float:
    """A time (unix seconds) or any real number a row carries (0.0 when left out or empty); ValueError when it is not
    one (a list, an object, a true/false, a text, NaN or infinity): :func:`json_rows` then drops the row."""
    if value is None or value == "":
        return 0.0
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"not a number: {type(value).__name__}")
    try:
        found = float(value)   # a text that is not a number raises ValueError itself
    except OverflowError as bad:
        raise ValueError(str(bad)) from None
    if not math.isfinite(found):
        raise ValueError("not a finite number")
    return found


def moment_or(value: Any, default: Optional[float] = 0.0) -> Optional[float]:
    """A single record's time or number; *default* when it is not one (a single record has no row to drop)."""
    try:
        return moment(value)
    except ValueError:
        return default


def count(value: Any) -> int:
    """A whole number one record carries; 0 when it is not one (a single record has no row to drop)."""
    try:
        return whole(value)
    except ValueError:
        return 0


def json_rows(build: Callable[[Mapping[str, Any]], Any], value: Any) -> tuple:
    """*build* of each JSON object in the list *value*; a row whose numbers do not read is dropped (and logged), so one
    malformed row from a shield or the helper never fails the whole read."""
    built = []
    for row in map(json_map, json_list(value)):
        try:
            built.append(build(row))
        except ValueError:
            logger.warning("blackbox: a malformed row was left out of a read", exc_info=True)
    return tuple(built)


__all__ = ["count", "json_list", "json_map", "json_rows", "moment", "moment_or", "whole"]
