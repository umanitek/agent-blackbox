"""The engine SDK's shield_settings screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/shield_settings_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class ShieldSettingOption(_Record):
    """One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not plainly supported."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    status: str = ''
    logo: str = ''
    note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingField(_Record):
    """One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``), ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key places (a wallet's)."""

    _NESTED: ClassVar[dict[str, type]] = {"options": ShieldSettingOption}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"key", "kind"})

    key: str = ""
    kind: Literal["toggle", "multi-pick", "lines"] | str = ""
    label: str = ''
    help: str = ''
    options: tuple[ShieldSettingOption, ...] = ()
    pattern: str = ''
    guards_key_places: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingValues(_Record):
    """One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"key"})

    key: str = ""
    values: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingUnread(_Record):
    """A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option, its text as stored (what a removal names), how Settings shows it, and why."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"option"})

    option: str = ""
    text: str = ''
    shown: str = ''
    why: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingsForm(_Record):
    """One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved *values* of its other fields, the *problems* of the saved settings and the stored entries not in force."""

    _NESTED: ClassVar[dict[str, type]] = {"fields": ShieldSettingField, "values": ShieldSettingValues, "unreadable": ShieldSettingUnread}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    enabled: bool = False
    fields: tuple[ShieldSettingField, ...] = ()
    values: tuple[ShieldSettingValues, ...] = ()
    problems: tuple[str, ...] = ()
    unreadable: tuple[ShieldSettingUnread, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ShieldSettingsChange(_Record):
    """Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it off, picking less, allowing more or listing fewer protected entries waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"values": ShieldSettingValues, "remove_unreadable": ShieldSettingValues}

    enabled: Optional[bool] = None
    values: tuple[ShieldSettingValues, ...] = ()
    remove_unreadable: tuple[ShieldSettingValues, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ShieldSettingField", "ShieldSettingOption", "ShieldSettingUnread", "ShieldSettingValues", "ShieldSettingsChange", "ShieldSettingsForm"]
