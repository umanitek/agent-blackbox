"""SSH access's records: the shapes every caller sees (the engine's dashboard, an add-on, a
companion app). Frozen dataclasses, so a value read once can be handed on without a copy.

Levels, in rising order (:data:`LEVELS`):

* ``flag`` — watch and alert only (the default);
* ``strict`` — only approved keys and certificates get in, unapproved sessions are ended, password
  logins are off; the machine never freezes;
* ``maximum`` — strict, and the machine freezes itself on unapproved access or tampering.

A freeze (:class:`FreezeState`) cuts the network to what must stay reachable, refuses SSH but for
approved keys, ends the other remote sessions and pauses AI agents. ``trusted`` the person may
lift; ``full`` only a signed release or the one-time release code lifts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Optional

Level = Literal["flag", "strict", "maximum"]
FreezeLevel = Literal["trusted", "full"]
FreezeBy = Literal["local", "organisation", "auto"]
UnfreezeBy = Literal["local", "organisation", "code", "timer"]
EntryKind = Literal["key", "authority"]
EntryOrigin = Literal["local", "organisation"]

#: The levels in rising order (a higher one never loses what a lower one does).
LEVELS: tuple[str, ...] = ("flag", "strict", "maximum")
DEFAULT_LEVEL = "flag"
FREEZE_LEVELS: tuple[str, ...] = ("trusted", "full")
FREEZE_BY: tuple[str, ...] = ("local", "organisation", "auto")
UNFREEZE_BY: tuple[str, ...] = ("local", "organisation", "code", "timer")
#: The levels at which sshd only lets approved keys in (and refuses passwords).
CONTROLLED_LEVELS: tuple[str, ...] = ("strict", "maximum")


def rank(level: str) -> int:
    """*level*'s place in :data:`LEVELS` (an unknown one ranks as the default)."""
    return LEVELS.index(level) if level in LEVELS else 0


@dataclass(frozen=True)
class KeyEntry:
    """One line of an ``authorized_keys`` file as the root helper read it. Never the key itself:
    its fingerprint (``SHA256:<base64 without padding>``, as ``ssh-keygen -lf`` prints it), type
    and comment (capped). *approved* is worked out here against the effective approved list."""

    user: str
    fingerprint: str
    key_type: str
    comment: str
    file: str
    cert_authority: bool
    approved: bool


@dataclass(frozen=True)
class Inventory:
    """Every key that can log in here. *complete* False means some file could not be read — never
    read it as "no keys"; *reason* says why (empty when complete)."""

    keys: tuple[KeyEntry, ...]
    read_at: float
    complete: bool
    reason: str


@dataclass(frozen=True)
class ApprovedEntry:
    """One approved key (``kind="key"``) or certificate authority (``kind="authority"``).

    *public_key* is ``<type> <base64>`` without a comment; a key already in an ``authorized_keys``
    file may leave it "" (the helper takes the line from that file), an authority may not.
    *users*: the accounts it may log in as (() = any it is already authorised for; for an
    authority, the accounts it signs for — () only for the person's own authority, meaning any
    account its certificate names; an organisation authority must name them). *sources*: the networks it may come from (() = anywhere).
    *expires_at*: unix seconds, 0 = never."""

    fingerprint: str
    kind: EntryKind
    public_key: str
    users: tuple[str, ...]
    sources: tuple[str, ...]
    label: str
    origin: EntryOrigin
    expires_at: int


@dataclass(frozen=True)
class OrganisationAccess:
    """What an add-on supplies for an organisation that manages this machine
    (:func:`..register_organisation_access`).

    *level* None: the organisation sets none; set: the person can not go lower. *keep_reachable*:
    addresses or networks that stay reachable while frozen (the organisation's server).
    *release_public_key*: the ed25519 key (64 hex) that signs a ``full`` release, "" for none.
    *statement* / *statement_signature*: the organisation's signed statement of these rules for
    this machine (exact JSON text and its ed25519 signature, hex), passed to the root helper
    untouched. Where root pinned the organisation's key, ONLY the statement counts there: the
    fields above are what this side shows and judges with, never what root enforces."""

    name: str
    level: Optional[Level]
    approved: tuple[ApprovedEntry, ...]
    revoked_fingerprints: tuple[str, ...]
    keep_reachable: tuple[str, ...]
    auto_freeze_level: FreezeLevel
    release_public_key: str
    local_entries_allowed: bool
    statement: str = ""
    statement_signature: str = ""
    #: The hash (64 hex, :func:`..freezing.release_code_hash`) of the organisation's standing
    #: offline release code for an automatic full freeze, "" for none (review round 3, E11).
    auto_release_code_hash: str = ""


@dataclass(frozen=True)
class FreezeState:
    """Whether this machine is frozen, as the root helper holds it. *in_effect* is measured each
    cycle by the helper (the firewall table and the sshd files present), never read back from a
    saved state (LES-166): a freeze asked for but not confirmed reads frozen and not in effect."""

    frozen: bool
    freeze_id: str
    level: FreezeLevel
    by: FreezeBy
    reason: str
    trigger: str
    since: float
    auto_release_at: float
    organisation: str
    in_effect: bool


@dataclass(frozen=True)
class FreezeParts:
    """What a freeze does now, part by part (LES-166): a freeze that pauses the agents while the network stays open
    must never read as one yes. *network*: ``in_effect`` (measured), ``not_supported`` (this system can not close its
    network), ``waiting`` (the helper has not taken it yet), ``unconfirmed`` (no helper reports), ``failed`` (the
    helper tried), "" when not frozen. *detail*: the same in plain words, for the person."""

    agents_paused: bool
    network: Literal["", "in_effect", "not_supported", "waiting", "unconfirmed", "failed"]
    detail: str


NOT_FROZEN = FreezeState(frozen=False, freeze_id="", level="trusted", by="local", reason="", trigger="", since=0.0,
                         auto_release_at=0.0, organisation="", in_effect=False)


@dataclass(frozen=True)
class ControlState:
    """sshd's control as the root helper last MEASURED it (LES-166: never read back from what was asked).

    ``controlled``: the helper holds sshd (the level it enforces is strict or maximum, or a freeze);
    ``in_effect``: True / False as measured, None when no fresh report says (unknown);
    ``error``: why control is not in force or was refused, "" when none;
    ``organisation_error``: why the organisation's latest statement was not taken, "" when none.
    """

    controlled: bool
    in_effect: Optional[bool]
    error: str
    organisation_error: str


@dataclass(frozen=True)
class Session:
    """One live SSH session, into this machine (``direction="in"``) or out of it (``"out"``).

    *fingerprint* is the key sshd logged for it ("" when none was logged, and always for an
    outgoing one); *approved* is True / False against the approved list, None when it can not be
    told (no fingerprint, or an outgoing session)."""

    direction: Literal["in", "out"]
    user: str
    remote_ip: str
    remote_port: int
    local_port: int
    pid: int
    started: float
    method: str
    fingerprint: str
    approved: Optional[bool]
    program: str


@dataclass(frozen=True)
class Effective:
    """What is in force: the level (the organisation's wins and can not be lowered), the approved
    entries that count (expired and revoked ones left out) and the organisation, if any."""

    level: Level
    approved: tuple[ApprovedEntry, ...]
    organisation: Optional[OrganisationAccess]
