"""The engine SDK's settings screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/settings_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record
from .notification import NotificationPolicy, NotificationPolicyChange


@dataclass(frozen=True)
class CategorySetting(_Record):
    """One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"key"})

    key: str = ""
    enabled: bool = True
    min_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'info'
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CategoryChange(_Record):
    """One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or raising the severity it flags from, waits for the person."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"key"})

    key: str = ""
    enabled: Optional[bool] = None
    min_severity: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Settings(_Record):
    """The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client)."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicy, "categories": CategorySetting}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"mode"})

    mode: Literal["audit", "block"] | str = ""
    block_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'critical'
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)
    conversation_text: Literal["off", "this-dashboard", "on"] | str = 'off'
    conversation_text_until: Optional[float] = None
    auto_attach: Optional[bool] = None
    record_prompt_text: bool = False
    history_days: int = 30
    categories: tuple[CategorySetting, ...] = ()
    category_labels: Mapping[str, str] = field(default_factory=dict)
    protected_paths: tuple[str, ...] = ()
    default_protected_paths: tuple[str, ...] = ()
    discover: bool = True
    osv_lookup: bool = True
    community_sandbox: bool = False
    report_min_severity: Literal["info", "low", "medium", "high", "critical"] | str = 'high'
    sharing_on: Optional[bool] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SettingsChange(_Record):
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    _NESTED: ClassVar[dict[str, type]] = {"notifications": NotificationPolicyChange, "categories": CategoryChange}

    mode: Optional[str] = None
    block_severity: Optional[str] = None
    notifications: Optional[NotificationPolicyChange] = None
    conversation_text: Optional[str] = None
    auto_attach: Optional[bool] = None
    record_prompt_text: Optional[bool] = None
    history_days: Optional[int] = None
    categories: tuple[CategoryChange, ...] = ()
    protected_paths: Optional[tuple[str, ...]] = None
    discover: Optional[bool] = None
    osv_lookup: Optional[bool] = None
    community_sandbox: Optional[bool] = None
    report_min_severity: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PromptTextDeleted(_Record):
    """What deleting the kept prompt text did, and only that: how many timeline entries lost their text (``deleted``). The entries themselves stay, and so do the findings and the audit trail. The state after (how many still hold text, the recording switch) is read with ``agents.prompt_text``, never carried here."""

    deleted: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["CategoryChange", "CategorySetting", "PromptTextDeleted", "Settings", "SettingsChange"]
