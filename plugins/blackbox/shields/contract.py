"""What every shield provides, and the typed records it answers with.

A **shield** is a named, opt-in protection pack for one kind of user (Trader Shield
for people who hold crypto). The design is **Strategy + Registry, by composition**:
a :class:`Shield` is a frozen record of metadata and plain callables (its mode, its
validator, its detectors, its gate, its status and events), so a shield is assembled
from functions and there is no base class to inherit from. The registry
(``shields/__init__.py``) holds the shields and is the only public entry.

Every other record here is a frozen dataclass with ``as_json()``: they are the only
shapes that cross to the dashboard, so a field is added here or nowhere.

Usage::

    TRADER = Shield(id="trader", name="Trader Shield", tagline="…", beta=True,
                    mode=mode.current, validate=mode.validate, detect=detectors.detect,
                    claims=gate.claims, allows=gate.allows, status=status.build,
                    events=events.report, settings_fields=mode.fields,
                    finding_kinds=KINDS, capabilities=CAPABILITIES,
                    packs=HERE / "wallets", page=HERE / "page" / "trader.html",
                    attacks=HERE / "attacks.json", detectors=(browser_extension, app_folder),
                    browser_roots=HERE / "browsers.json")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Protocol

from ..detection import Finding
from ..kernel.settings import ShieldSettings

from .json_records import JsonValue, _plain, _record_json
from .event_records import EventFact, SessionSummary, ShieldEvent, TimelineStep, event_id
from .setting_lists import StoredLists
from .shield_api import ShieldApi

logger = logging.getLogger(__name__)

__all__ = ["EventFact", "JsonValue", "SessionSummary", "ShieldEvent", "TimelineStep", "event_id"]


class PackDetector(Protocol):
    """One detector of a shield, as the pack loader sees it (a module satisfies this).

    ``KINDS`` names the pack kinds it serves (``("desktop-app", "cli-key-file")``);
    ``validate_pack(manifest)`` checks that kind's own block of a ``supported`` pack's
    manifest and answers the first problem as one sentence, or None when it is valid.
    """

    KINDS: tuple[str, ...]

    def validate_pack(self, manifest: Mapping[str, Any]) -> Optional[str]: ...


@dataclass(frozen=True)
class ShieldMode:
    """The setting in force for one shield: on or off, plus its options.

    *options* maps an option to its chosen values (``{"wallets": ("metamask",)}``).
    A chosen pack that is not supported right now stays here (reported, never
    dropped). *personal* names the options that hold personal data (the operator's
    own wallet addresses); ``as_json()`` leaves them out unless asked. *problems*: the
    stored entries that could not be read, each dropped alone (``setting_lists``), shown by
    ``as_json()`` only when there are any. *unreadable*: the shield's own mode could not be read at all
    (it runs as off, and nothing about its lists is known; ``as_json()`` says so only then).
    """

    enabled: bool
    options: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    personal: frozenset[str] = frozenset()
    problems: tuple[str, ...] = ()
    unreadable: bool = False

    def as_json(self, include_personal: bool = False) -> dict[str, JsonValue]:
        options: dict[str, JsonValue] = {key: list(values) for key, values in self.options.items()
                   if include_personal or key not in self.personal}
        shown: dict[str, JsonValue] = {"problems": list(self.problems)} if self.problems else {}
        unread: dict[str, JsonValue] = {"unreadable": True} if self.unreadable else {}
        return {"enabled": self.enabled, **options, **shown, **unread}


@dataclass(frozen=True)
class StatusRow:
    """One line of a status section: an icon, its state, the text and a smaller line under it."""

    icon: str
    state: str
    text: str
    sub: str = ""
    logo: str = ""

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class StatusSection:
    """A titled group of rows on a shield's card ("Found on this machine", "Always watching")."""

    title: str
    help: str
    rows: tuple[StatusRow, ...] = ()

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class ShieldStatus:
    """What a shield's dashboard card shows; *blocking* is Blackbox's audit/block mode."""

    shield_id: str
    mode: ShieldMode
    blocking: bool
    sections: tuple[StatusSection, ...] = ()

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)   # mode.as_json() without personal options


@dataclass(frozen=True)
class AttackRow:
    """One row of a shield's tested attack table; *targets* are pack or capability ids."""

    id: str
    group: str
    targets: tuple[str, ...]
    proof: str          # test | bench
    outcome: str        # blocked | flagged | missed | allowed
    title: str
    how: str
    tool: str
    args: Mapping[str, JsonValue] = field(default_factory=dict)
    evidence: tuple[str, ...] = ()

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class Capability:
    """Something a shield protects that is not a pack (``exchanges``, ``keychain`` …).

    *claims* are identifier patterns its gate claims; empty = display-only (shown on
    the page and in the table, never gated by the shield).
    """

    id: str
    name: str
    note: str
    claims: tuple[str, ...] = ()

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class FindingKind:
    """What a shield's detectors emit or claim, with the sighting layer's classification.

    One of *identifier* (a pattern such as ``"secret:seed-phrase"`` or
    ``"*:crypto-wallet"``) or *category* (a file category) names the kind; *goal*,
    *resource* and *attack* are its row in ``community/sighting/classification.py``.
    """

    goal: str
    resource: str
    attack: str
    identifier: str = ""
    category: str = ""

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


#: A multi-pick option's statuses. Only the UNPICKABLE ones are drawn greyed out; a
#: ``not installed`` choice stays pickable (the person may choose an agent before installing it)
#: and is drawn with that note (BB-SHIELDS-001: an empty status was drawn as "not available").
OPTION_SUPPORTED = "supported"
OPTION_NOT_INSTALLED = "not installed"
OPTION_UNAVAILABLE = "unavailable"
OPTION_NEEDS_HELPER = "needs-helper"
OPTION_PLANNED = "planned"
UNPICKABLE_OPTION_STATUSES = frozenset({OPTION_UNAVAILABLE, OPTION_NEEDS_HELPER, OPTION_PLANNED})


@dataclass(frozen=True)
class SettingOption:
    """One choice of a multi-pick setting: an id, its name, its status (one of the
    ``OPTION_*`` constants above), a logo URL, and *note* — the sentence that says why, shown
    beside a choice that is not plainly ``supported`` (for example the reason this machine can
    not sandbox an agent)."""

    id: str
    name: str
    status: str
    logo: str = ""
    note: str = ""

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class SettingField:
    """How Settings draws one field of a shield's group.

    *kind* is ``toggle`` (a boolean), ``multi-pick`` (ids from *options*) or ``lines``
    (a list of strings typed one per line); a ``lines`` field may carry *pattern*, a
    regular expression each line must match in full — the page leaves out (never sends)
    a line that does not, and the shield's validator is still the authority.
    """

    key: str
    kind: str
    label: str
    help: str = ""
    options: tuple[SettingOption, ...] = ()
    pattern: str = ""
    #: True when each picked option guards that choice's own key places (Trader's wallets):
    #: the Protected files list then shows "<name> · everywhere it keeps its keys" for it.
    guards_key_places: bool = False

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class PackLogo:
    """A pack's logo: the SVG file, the terms that allow showing it, where it came from."""

    file: str
    terms: str
    source: str = ""

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class Pack:
    """One protected thing inside a shield (a wallet), described by data in its folder.

    *status* is ``supported`` / ``planned`` from the manifest, or ``unavailable`` when
    the manifest failed validation — then *reason* says why, and the pack is never
    used to build a matcher. *data* is the kind's own block (validated by its detector).
    """

    id: str
    name: str
    kind: str
    status: str
    order: int
    folder: Path
    data: Mapping[str, JsonValue] = field(default_factory=dict)
    logo: Optional[PackLogo] = None
    verified: str = ""
    source: str = ""
    reason: str = ""

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class BrowserRoot:
    """Where one browser keeps its profiles, as a path template (``~/.mozilla/firefox/*``).

    *profiles* is ``children`` (the root holds profile folders) or ``self`` (the root
    is a profile, or holds no profile folder).
    """

    browser: str
    engine: str         # chromium | firefox
    os: str             # linux | macos | windows
    path: str
    profiles: str       # children | self
    install: str        # native | snap | flatpak
    verified: str
    source: str

    def as_json(self) -> dict[str, JsonValue]:
        return _record_json(self)


@dataclass(frozen=True)
class ShieldAlert:
    """One thing a shield wants the person told now (``Shield.alerts``; ``notify`` shows it).

    *title* and *text* are LOCK-SCREEN SAFE (no path, address, user name or command); *detail* is
    the full sentence for inside the app. *key* is stable for the thing reported. *finding*: the
    identifier of the audit finding this alert already speaks for ("" = none), so that finding is
    not announced a second time. *agent*: the agent id it is about ("" = none). *category*: which
    of the person's notification switches covers it (``notify.CATEGORIES``): ``security`` for
    anything stopped, flagged or worth a look; ``watched`` for news from a watched folder."""

    key: str
    kind: str
    ts: float
    severity: str
    title: str
    text: str
    detail: str = ""
    agent: str = ""
    finding: str = ""
    category: str = "security"


@dataclass(frozen=True)
class Shield:
    """One shield: metadata plus the callables that make it work (Strategy; no base class).

    *packs* is the folder of pack folders; the shield's own folder is its parent, and
    every file the loader reads must lie inside it. *detectors* are the pack kinds'
    validators (see :class:`PackDetector`); *browser_roots* is its ``browsers.json``,
    when it ships one. *use_data* receives the packs and roots the registry loaded (read once).
    """

    id: str
    name: str
    tagline: str
    beta: bool
    mode: Callable[[], ShieldMode]
    validate: Callable[[dict[str, Any]], ShieldSettings]
    detect: Callable[[str, Any, ShieldMode], list[Finding]]
    claims: Callable[[Mapping[str, Any]], bool]
    allows: Callable[[Mapping[str, Any], ShieldMode], bool]
    status: Callable[[ShieldMode], ShieldStatus]
    events: Callable[[], list[ShieldEvent]]
    settings_fields: Callable[[], list[SettingField]]
    finding_kinds: tuple[FindingKind, ...]
    capabilities: tuple[Capability, ...]
    packs: Path
    page: Path
    attacks: Path
    detectors: tuple[PackDetector, ...] = ()
    browser_roots: Optional[Path] = None
    use_data: Optional[Callable[[tuple[Pack, ...], tuple[BrowserRoot, ...]], None]] = None
    #: Named endpoints beyond the card and the events (:mod:`.shield_api`); None = none.
    api: Optional[ShieldApi] = None
    #: The list options that are ALLOW-lists: adding an entry turns protection down (who may
    #: SSH in, hosts an agent may reach, names never blocked). Every other list option is a
    #: protecting list, where REMOVING an entry turns protection down. Read by ``approvals``.
    allow_lists: frozenset[str] = frozenset()
    #: ``prompt_check(text, mode) -> findings`` for a prompt the person sends an agent (flags only:
    #: a prompt touches nothing; the tool call it leads to is what is refused). None = none.
    prompt_check: Optional[Callable[[str, ShieldMode], list[Finding]]] = None
    #: ``describe_change(option, values, added) -> sentence`` for the person's approval dialog when a
    #: list change turns protection down (KI-538: never internal ids); None = a plain sentence
    #: built from the shield's name.
    describe_change: Optional[Callable[[str, list[str], bool], str]] = None
    #: ``alerts() -> [ShieldAlert]``, newest first: what the notifier may tell the person. None = none.
    #: Read only while the shield is engaged.
    alerts: Optional[Callable[[], list[ShieldAlert]]] = None
    #: ``always_alerts() -> [ShieldAlert]``: alerts offered to the notifier WHATEVER the shield's switch, for a
    #: protection that can be in force with the shield off (Network Shield's freeze on an organisation's machine;
    #: BB-411). Kept apart from :attr:`alerts` so the rest stay behind the switch. None = none.
    always_alerts: Optional[Callable[[], list[ShieldAlert]]] = None
    #: ``stored_lists() -> StoredLists``: its list options as stored, with how each is saved — Settings
    #: lists each entry out of force with a Remove button, and approvals fold two spellings of one entry.
    stored_lists: Optional[Callable[[], StoredLists]] = None

    @property
    def folder(self) -> Path:
        """The shield's own folder: everything it ships lives inside it."""
        return self.packs.parent

    def lists(self) -> StoredLists:
        """Its list options as stored (:attr:`stored_lists`); none when it has none or they can not be read
        (nothing is then listed to remove, and approvals compare entries as written — they ask more, never less)."""
        try:
            return self.stored_lists() if self.stored_lists else StoredLists()
        except Exception as exc:   # health: allow BLE001 -- one shield's unreadable config never takes the settings view down
            logger.warning("blackbox: shield %s stored lists could not be read: %s", self.id, exc)
            return StoredLists()

    def as_json(self) -> dict[str, JsonValue]:
        """The shield's descriptive fields (its callables do not serialise)."""
        return {"id": self.id, "name": self.name, "tagline": self.tagline, "beta": self.beta,
                "finding_kinds": _plain(self.finding_kinds), "capabilities": _plain(self.capabilities)}


@dataclass(frozen=True)
class ShieldsSnapshot:
    """Every registered shield paired with its mode, read once (one config read per hook call)."""

    entries: tuple[tuple[Shield, ShieldMode], ...] = ()

    def mode(self, shield_id: str) -> Optional[ShieldMode]:
        """The mode *shield_id* had when the snapshot was taken (None for an unknown id)."""
        return next((mode for shield, mode in self.entries if shield.id == shield_id), None)

    def as_json(self) -> dict[str, JsonValue]:
        return {shield.id: mode.as_json() for shield, mode in self.entries}
