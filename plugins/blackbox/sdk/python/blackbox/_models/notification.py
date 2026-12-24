"""The engine SDK's notification screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/notification_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class NotificationPolicy(_Record):
    """The notification policy, whole: all notices, security (on by default), an agent starting and ending, a session summary (also every ``digest_minutes`` while it runs), a new file in a watched folder, the finding's own title (``details``), quiet hours ("HH:MM-HH:MM": only critical security notices), the most a minute from each source, the agents never shown. Set by ``NotificationPolicyChange``: notices off or an agent muted waits for the person."""

    enabled: bool = True
    security: bool = True
    lifecycle: bool = False
    digest: bool = False
    watched: bool = True
    details: bool = False
    quiet_hours: str = ''
    per_minute: int = 6
    muted_agents: tuple[str, ...] = ()
    digest_minutes: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationPolicyChange(_Record):
    """A change of the notification policy: each field left out stays as it is. Turning ``enabled`` or ``security`` off, or muting an agent, tells the person less about threats: that waits for the person. ``muted_agents`` is the whole list of agent ids never shown; ``quiet_hours`` "HH:MM-HH:MM" (local time, "" none: only critical security notices are shown then); ``per_minute`` 1 to 60 from each source; ``digest_minutes`` 0 to 720."""

    enabled: Optional[bool] = None
    security: Optional[bool] = None
    lifecycle: Optional[bool] = None
    digest: Optional[bool] = None
    watched: Optional[bool] = None
    details: Optional[bool] = None
    quiet_hours: Optional[str] = None
    per_minute: Optional[int] = None
    muted_agents: Optional[tuple[str, ...]] = None
    digest_minutes: Optional[int] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Notice(_Record):
    """One notification, as Blackbox words it. ``title`` and ``body`` are lock-screen safe (which agent, what it did, Blackbox's verdict — never a path, a command, a prompt or an address); ``detail`` is the finding's own redacted title, for inside an app or when the person turned details on. ``at``: when it happened (unix seconds). ``category``: security, lifecycle, digest or watched; ``level``: info, warning or critical. ``deliver`` is false when the policy holds it back from the screen, ``held`` says why (quiet-hours, muted, rate; "" when it is shown); ``delivery`` is what the plugin's own notifier made of it (delivered, fallback, not-shown; "" when it did not take it)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    seq: int = 0
    at: float = 0.0
    category: str = ''
    kind: str = ''
    level: str = ''
    title: str = ''
    body: str = ''
    detail: str = ''
    agent: str = ''
    agent_name: str = ''
    instance: str = ''
    project: str = ''
    deliver: bool = True
    held: str = ''
    delivery: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationFeed(_Record):
    """The feed after a cursor, oldest first: ``top`` is the newest notice's ``seq``, ``delivered`` the cursor up to which a deliverer showed it, ``holder`` who holds the delivery lease ("" when the plugin's own notifier delivers)."""

    _NESTED: ClassVar[dict[str, type]] = {"notices": Notice}

    top: int = 0
    delivered: int = 0
    holder: str = ''
    notices: tuple[Notice, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LeaseRequest(_Record):
    """*holder* (the app's name, at most 40 characters) shows the notifications for the next *seconds* (at most 120; renew before it runs out; 0 gives the lease up). The plugin's own notifier is silent meanwhile."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"holder"})

    holder: str = ""
    seconds: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationLease(_Record):
    """The lease after a claim: who holds it ("" when given up), the seconds granted, when it runs out (unix seconds; none when given up) and the feed's delivered cursor, where the holder starts showing."""

    holder: str = ''
    seconds: float = 0.0
    until: Optional[float] = None
    delivered: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class DeliveredMark(_Record):
    """The feed is shown up to *seq*."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"seq"})

    seq: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class DeliveredCursor(_Record):
    """Where the delivered cursor is now: it moves forward only, and never past the feed's top."""

    delivered: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotifierState(_Record):
    """The plugin's own notifier on this machine. ``kind``: app (Blackbox's notifier app), fallback (the system's script notifier) or none; ``available``: a notice reaches the screen from it; ``permission``: authorized, denied, not-determined or unknown; ``detail``: one plain sentence for the person. ``settings`` / ``settings_label``: the link that opens the system's notification settings for Blackbox and its button's words ("" when there is nothing to change there). ``can_ask``: the system has not asked the person yet and Blackbox may ask now (``allow``, from the person's click). ``screen_hidden``: the screen is shared or mirrored, so a notification waits in the notification centre."""

    kind: str = 'none'
    available: bool = False
    permission: str = 'unknown'
    detail: str = ''
    settings: str = ''
    settings_label: str = ''
    can_ask: bool = False
    screen_hidden: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationDelivery(_Record):
    """What became of one notification: ``outcome`` delivered (the system's notification centre took it), fallback (through the system's script notifier) or not-shown; ``detail`` says it in one plain sentence."""

    outcome: str = 'not-shown'
    detail: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationTest(_Record):
    """One harmless notification handed to the system now: ``sent`` only when the system took it, what became of it and the notifier's state after."""

    _NESTED: ClassVar[dict[str, type]] = {"delivery": NotificationDelivery, "notifier": NotifierState}

    sent: bool = False
    delivery: NotificationDelivery = field(default_factory=NotificationDelivery)
    notifier: NotifierState = field(default_factory=NotifierState)
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["DeliveredCursor", "DeliveredMark", "LeaseRequest", "Notice", "NotificationDelivery", "NotificationFeed", "NotificationLease", "NotificationPolicy", "NotificationPolicyChange", "NotificationTest", "NotifierState"]
