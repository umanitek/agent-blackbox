"""The engine SDK's addition screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/addition_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping

from .._record import _Record


@dataclass(frozen=True)
class ShieldAddition(_Record):
    """What an installed add-on serves on a shield: ``shield`` and ``name`` say which, ``provider`` is the add-on's package, ``data`` its record as JSON (the listing's ``schema`` describes it)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"shield", "name", "provider", "data"})

    shield: str = ""
    name: str = ""
    provider: str = ""
    data: Mapping[str, object] = field(default_factory=dict)
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldAdditionInfo(_Record):
    """One addition a shield serves: ``method`` GET (it only reads) or POST (it changes); ``params``, the query names a GET reads; ``schema``, the JSON Schema of its ``data``; ``judged``, a POST that may wait for the person (428)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name", "method", "provider", "params", "schema"})

    name: str = ""
    method: str = ""
    provider: str = ""
    params: tuple[str, ...] = ()
    schema: Mapping[str, object] = field(default_factory=dict)
    judged: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AdditionChange(_Record):
    """A change sent to addition ``name`` of a shield: ``body`` is the add-on's own (its JSON object, as it takes it)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name", "body"})

    name: str = ""
    body: Mapping[str, object] = field(default_factory=dict)
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AdditionChange", "ShieldAddition", "ShieldAdditionInfo"]
