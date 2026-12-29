"""The public records of what an installed add-on serves on a shield (DEC-346): the engine names no addition, so these
two carry any of them, the add-on's own record inside.

* ``ShieldAddition`` — one addition's answer: which shield and addition, the add-on that serves it, and ``data``, the
  add-on's record as JSON (its JSON Schema is the listing's ``schema``);
* ``ShieldAdditionInfo`` — one row of a shield's listing: what an addition takes and gives;
* ``AdditionChange`` — a change sent to an addition: its ``name`` and the add-on's own ``body``.

Every one is the OWNER's; the read-only view sees an addition only through the add-on's reduction, its places
emptied. Standard library only. Registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class ShieldAddition:
    """What an installed add-on serves on a shield: ``shield`` and ``name`` say which, ``provider`` is the add-on's
    package, ``data`` its record as JSON (the listing's ``schema`` describes it)."""

    shield: str
    name: str
    provider: str
    data: Mapping[str, Any]


@dataclass(frozen=True)
class ShieldAdditionInfo:
    """One addition a shield serves: ``method`` GET (it only reads) or POST (it changes); ``params``, the query names a
    GET reads; ``schema``, the JSON Schema of its ``data``; ``judged``, a POST that may wait for the person (428)."""

    name: str
    method: str
    provider: str
    params: tuple[str, ...]
    schema: Mapping[str, Any]
    judged: bool = False


@dataclass(frozen=True)
class AdditionChange:
    """A change sent to addition ``name`` of a shield: ``body`` is the add-on's own (its JSON object, as it takes it)."""

    name: str
    body: Mapping[str, Any]
