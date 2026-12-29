"""The public records of the protection settings through v1 (``settings.get`` / ``settings.update``): what the
person may read and set, and the change a client sends (sharing consent is never one, DEC-275).

* ``Settings.notifications`` — the notification policy (``NotificationPolicy``, in ``notification_records``);
* ``CategorySetting`` / ``CategoryChange`` — one detection category's policy, and a change of it;
* ``Settings`` — the protection settings as they are now;
* ``SettingsChange`` — the settings to change, a field left out staying as it is;
* ``PromptTextDeleted`` — what deleting the person's kept prompt text did.

Standard library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional

from .notification_records import NotificationPolicy, NotificationPolicyChange
from .records import MODES, SEVERITIES, one_of


@dataclass(frozen=True)
class CategorySetting:
    """One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in
    ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``)."""

    key: str
    enabled: bool = True
    min_severity: str = one_of(*SEVERITIES, default="info")


@dataclass(frozen=True)
class CategoryChange:
    """One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or
    raising the severity it flags from, waits for the person."""

    key: str
    enabled: Optional[bool] = None
    min_severity: Optional[str] = None   # one of the severities (info … critical): the settings writer checks it


@dataclass(frozen=True)
class Settings:
    """The protection settings a client may read and set (sharing consent is not one: only the
    person gives it, never a client)."""

    mode: str = one_of(*MODES)
    block_severity: str = one_of(*SEVERITIES, default="critical")
    notifications: NotificationPolicy = field(default_factory=NotificationPolicy)
    #: Who may read the conversation text Blackbox keeps (DEC-290): as it is served NOW (an expired "on" reads what it
    #: falls back to), and when "on" ends while it is in force.
    conversation_text: str = one_of("off", "this-dashboard", "on", default="off")
    conversation_text_until: Optional[float] = None
    auto_attach: Optional[bool] = None   # new agents protected automatically (None: settings not read yet, never "off")
    record_prompt_text: bool = False   # the text of the person's prompts is kept (on this machine, secrets removed)
    history_days: int = 30   # how long the agent history, and any kept text, is kept (1-365 days)
    categories: tuple[CategorySetting, ...] = ()   # every detection category's policy, in the engine's order
    category_labels: Mapping[str, str] = field(default_factory=dict)   # each category's name on the screen, by key
    #: The file paths File Access protection guards (patterns, e.g. ``~/.ssh/*``), and what a reset restores (read only).
    protected_paths: tuple[str, ...] = ()
    default_protected_paths: tuple[str, ...] = ()
    discover: bool = True   # discovering new threats (turning it off waits for the person)
    osv_lookup: bool = True   # checking packages against the vulnerability database (off waits for the person)
    #: Community sharing's own options (they share nothing by themselves: sharing is the person's, DEC-275): sandbox
    #: mode (shares go to the graph's sandbox lane, which no rule reads) and the lowest severity a share is made from.
    community_sandbox: bool = False
    report_min_severity: str = one_of(*SEVERITIES, default="high")
    #: Whether community sharing is on now (the switch AND the person's consent in force); None when it could not be
    #: told. Read only: only the person turns sharing on or off, on the dashboard or with ``blackbox report``.
    sharing_on: Optional[bool] = None


@dataclass(frozen=True)
class SettingsChange:
    """The settings to change; a field left out stays as it is. Lowering protection waits for the person."""

    mode: Optional[str] = None
    block_severity: Optional[str] = None
    notifications: Optional[NotificationPolicyChange] = None   # a field it leaves out stays as it is
    #: "off", "this-dashboard" or "on" (24 hours); each step up waits for the person (DEC-290).
    conversation_text: Optional[str] = None
    auto_attach: Optional[bool] = None   # protect new agents automatically; off waits for the person (protecting switch)
    record_prompt_text: Optional[bool] = None   # keep prompts' text: on waits for the person (a privacy change), off at once
    history_days: Optional[int] = None   # the history's retention, 1-365 days
    categories: tuple[CategoryChange, ...] = ()   # the detection categories to change (none: they stay)
    #: The WHOLE list of protected paths (at most 100): it replaces the saved one. Removing any entry waits for the person;
    #: only adding applies at once.
    protected_paths: Optional[tuple[str, ...]] = None
    discover: Optional[bool] = None   # off waits for the person
    osv_lookup: Optional[bool] = None   # off waits for the person
    community_sandbox: Optional[bool] = None
    report_min_severity: Optional[str] = None   # one of the severities (info … critical): the settings writer checks it


@dataclass(frozen=True)
class PromptTextDeleted:
    """What deleting the kept prompt text did, and only that: how many timeline entries lost their text (``deleted``).
    The entries themselves stay, and so do the findings and the audit trail. The state after (how many still hold
    text, the recording switch) is read with ``agents.prompt_text``, never carried here."""

    deleted: int = 0


__all__ = ["CategoryChange", "CategorySetting", "PromptTextDeleted", "Settings", "SettingsChange"]
