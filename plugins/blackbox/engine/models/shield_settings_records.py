"""The public records of a shield's settings form (``/api/v1/shields/{id}/settings``): what Settings draws for one
shield, its saved values, and a change to them.

* ``ShieldSettingsForm`` (with ``ShieldSettingField``, ``ShieldSettingOption``, ``ShieldSettingValues``,
  ``ShieldSettingUnread``) — the shield's fields in order (the engage switch first), whether it is on, each option's
  chosen ids or lines, what is wrong with the saved settings, and stored entries not in force.
* ``ShieldSettingsChange`` — switch the shield on or off, replace an option's values, or remove stored entries that
  are not in force. Turning protection down waits for the person (the approvals judge of the dashboard's Save).

Every one is the OWNER's: an option may be personal (the person's own wallet addresses). Standard library only, like
``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .records import one_of


@dataclass(frozen=True)
class ShieldSettingOption:
    """One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as
    ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not
    plainly supported."""

    id: str
    name: str = ""
    status: str = ""
    logo: str = ""
    note: str = ""


@dataclass(frozen=True)
class ShieldSettingField:
    """One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``),
    ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when
    it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key
    places (a wallet's)."""

    key: str
    kind: str = one_of("toggle", "multi-pick", "lines")
    label: str = ""
    help: str = ""
    options: tuple[ShieldSettingOption, ...] = ()
    pattern: str = ""
    guards_key_places: bool = False


@dataclass(frozen=True)
class ShieldSettingValues:
    """One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*)."""

    key: str
    values: tuple[str, ...] = ()


@dataclass(frozen=True)
class ShieldSettingUnread:
    """A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option,
    its text as stored (what a removal names), how Settings shows it, and why."""

    option: str
    text: str = ""
    shown: str = ""
    why: str = ""


@dataclass(frozen=True)
class ShieldSettingsForm:
    """One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved
    *values* of its other fields, the *problems* of the saved settings and the stored entries not in force."""

    id: str
    enabled: bool = False
    fields: tuple[ShieldSettingField, ...] = ()
    values: tuple[ShieldSettingValues, ...] = ()
    problems: tuple[str, ...] = ()
    unreadable: tuple[ShieldSettingUnread, ...] = ()


@dataclass(frozen=True)
class ShieldSettingsChange:
    """Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored
    entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it
    off, picking less, allowing more or listing fewer protected entries waits for the person."""

    enabled: Optional[bool] = None
    values: tuple[ShieldSettingValues, ...] = ()
    remove_unreadable: tuple[ShieldSettingValues, ...] = ()


__all__ = ["ShieldSettingField", "ShieldSettingOption", "ShieldSettingUnread", "ShieldSettingValues",
           "ShieldSettingsChange", "ShieldSettingsForm"]
