"""The checks a namespace makes of an argument it turns into a request itself: a list it copies, a mapping it walks, a
switch it reads, a record it unpacks. Each raises ``TypeError`` naming the parameter, before anything is sent.

Usage (inside a namespace only)::

    body = {"agents": words("agents", agents), "ports": numbers("ports", ports), "stopped": switch("stopped", stopped)}

WHY: a word given for a list was split into its letters (``list("abc")``), ``bool("yes")`` turned a switch on, and a
word or a list given for a mapping or a record ended in an ``AttributeError`` from deep inside the client. An argument
the client sends as it is goes to the engine, which judges it (a 400 naming the field).
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def _sequence(name: str, value: object) -> Sequence[Any]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{name} is a list (or a tuple), not {type(value).__name__}")
    return value


def words(name: str, value: object) -> list[str]:
    """*value* as a list of words; TypeError when it is a word itself, not a list, or holds anything but words."""
    found = _sequence(name, value)
    if not all(isinstance(each, str) for each in found):
        raise TypeError(f"{name} is a list of words")
    return list(found)


def numbers(name: str, value: object) -> list[int]:
    """*value* as a list of whole numbers (never a switch); TypeError otherwise."""
    found = _sequence(name, value)
    if not all(isinstance(each, int) and not isinstance(each, bool) for each in found):
        raise TypeError(f"{name} is a list of whole numbers")
    return list(found)


def records(name: str, value: object, kind: type) -> list[Any]:
    """*value* as a list of *kind* records; TypeError otherwise."""
    found = _sequence(name, value)
    if not all(isinstance(each, kind) for each in found):
        raise TypeError(f"{name} is a list of {kind.__name__}")
    return list(found)


def lists_by_key(name: str, value: object) -> list[tuple[str, list[str]]]:
    """*value*, a mapping of a key to its words, as (key, words) pairs; TypeError otherwise."""
    if not isinstance(value, Mapping):
        raise TypeError(f"{name} is a mapping of a key to its words, not {type(value).__name__}")
    if not all(isinstance(key, str) for key in value):
        raise TypeError(f"{name}'s keys are words")
    return [(key, words(f"{name}[{key!r}]", each)) for key, each in value.items()]


def mapping(name: str, value: object) -> dict[str, Any]:
    """*value* as a dict; TypeError when it is not a mapping."""
    if not isinstance(value, Mapping):
        raise TypeError(f"{name} is a mapping, not {type(value).__name__}")
    return dict(value)


def switch(name: str, value: object) -> bool:
    """*value* when it is True or False; TypeError otherwise (never ``bool("yes")``)."""
    if not isinstance(value, bool):
        raise TypeError(f"{name} is True or False, not {type(value).__name__}")
    return value


__all__ = ["lists_by_key", "mapping", "numbers", "records", "switch", "words"]
