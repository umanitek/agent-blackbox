"""The person's own SSH access setting: the level and their approved entries, in Network Shield's
section (``shields.network-shield.ssh_level`` / ``ssh_approved``).

Read entry by entry (LES-PENDING-72c44c): a bad stored entry is dropped alone and named in
``problems``, every good one stays. Written strictly (one bad entry refuses the whole save, and
nothing is stored), and only through :func:`save_settings` — the general settings route refuses
these keys (``mode.validate``), so lowering the level or approving a key always goes through the
SSH access endpoint, which asks the person first (``api``).

**Lockout guard:** strict or maximum with no approved entry at all (the person's and the
organisation's together) is refused at write time with why — sshd would let nobody in. The root
helper refuses the same plan again on its side.

**Not-supported guard:** where the helper says it can not control sshd (macOS for now), raising the
level is refused with that reason and no advice to approve a key, which can not help there (BB-430).

**Cut-off guard:** raising the level to strict or maximum is refused while the person asking is
in over SSH with a key the new list does not approve, naming that session's key (``caller``,
:func:`cut_off_reason`). WHY (live round 1): at strict and above the helper ends unapproved
sessions at once, and at maximum one also freezes the machine — so the person switching it on
over SSH with a key they had not approved was cut off without a word.

Usage::

    now = settings()                  # SshSettings(level="flag", entries=(), problems=())
    save_settings("strict", (entry,)) # raises SettingsRefused with the sentence
    unread_approved()                 # [Unread(...)]: each stored entry out of force, for its Remove button
    save_settings("strict", (entry,), remove_unreadable=[text])   # one of those taken out on purpose
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

from ....kernel.os_layout import system_words
from ...setting_lists import ListRule, Unread, full, saved, unreadable
from .. import mode as mode_module
from .keys import INSPECT_USER, entry_json, read_entry
from .model import CONTROLLED_LEVELS, DEFAULT_LEVEL, LEVELS, ApprovedEntry, rank

#: Most entries the person may approve.
MAX_LOCAL_ENTRIES = 200
LOCKOUT = ("SSH access can not be strict or maximum with no approved key or certificate authority: "
           "nobody could log in. Approve at least one first.")


class SettingsRefused(ValueError):
    """A save refused, with the sentence to show (nothing was stored)."""


@dataclass(frozen=True)
class SshSettings:
    """The stored setting: *level*, the person's *entries* (origin ``local``) and *problems*, one
    sentence per stored entry that could not be read and is ignored."""

    level: str
    entries: tuple[ApprovedEntry, ...]
    problems: tuple[str, ...]


def read_settings(section: Mapping[str, Any]) -> SshSettings:
    """The setting as *section* (Network Shield's stored config section) holds it."""
    problems: list[str] = []
    level = section.get(mode_module.OPT_SSH_LEVEL, DEFAULT_LEVEL)
    if level not in LEVELS:
        problems.append(f"shields.{mode_module.SHIELD_ID}.ssh_level is not valid; {DEFAULT_LEVEL} is used")
        level = DEFAULT_LEVEL
    raw = section.get(mode_module.OPT_SSH_APPROVED, [])
    if not isinstance(raw, list):
        return SshSettings(level, (), (*problems, f"shields.{mode_module.SHIELD_ID}.ssh_approved is not a list and is ignored"))
    entries: dict[str, ApprovedEntry] = {}
    for index, item in enumerate(raw):
        entry = read_entry(item, origin="local")
        if entry is None:
            problems.append(f"shields.{mode_module.SHIELD_ID}.ssh_approved[{index}] is not valid and is ignored")
        elif len(entries) < MAX_LOCAL_ENTRIES:
            entries.setdefault(entry.fingerprint, entry)
    return SshSettings(level, tuple(entries.values()), tuple(problems))


def settings() -> SshSettings:
    """The setting in force now, read from the config like every other setting."""
    return read_settings(mode_module.stored_section())


def _strict_entries(raw: Iterable[ApprovedEntry | Mapping[str, Any]]) -> tuple[ApprovedEntry, ...]:
    entries: dict[str, ApprovedEntry] = {}
    for index, item in enumerate(raw):
        entry = read_entry(entry_json(item) if isinstance(item, ApprovedEntry) else item, origin="local")
        if entry is None:
            raise SettingsRefused(f"approved entry {index + 1} is not valid (a key needs its SHA256 fingerprint or its "
                                  "public key; an authority needs its public key; users, sources and label must be valid)")
        entries.setdefault(entry.fingerprint, entry)
    if len(entries) > MAX_LOCAL_ENTRIES:
        raise SettingsRefused(f"at most {MAX_LOCAL_ENTRIES} approved entries")
    return tuple(entries.values())


def _listed_text(raw: Any) -> Optional[str]:
    entry = read_entry(raw, origin="local")
    return None if entry is None else json.dumps(entry_json(entry), sort_keys=True)


#: How ``ssh_approved`` is stored: each entry listed by its whole JSON, read as it is written.
APPROVED_RULE = ListRule(str, MAX_LOCAL_ENTRIES, name=_listed_text, opens=True, what="an approved key or certificate authority")


def unread_approved() -> list[Unread]:
    """Each stored approved entry out of force (it approves nobody): one that can not be read, one past the limit."""
    return unreadable(mode_module.OPT_SSH_APPROVED, mode_module.stored_section().get(mode_module.OPT_SSH_APPROVED), APPROVED_RULE)


def _rows(entries: tuple[ApprovedEntry, ...], gone: Sequence[str] = ()) -> list[Any]:
    """The rows to store for *entries*: one stored already as its stored row, and every stored row that
    can not be read kept as it is (``setting_lists.saved``) — it approves nobody until it reads cleanly —
    unless *gone* names it."""
    written = {json.dumps(entry_json(entry), sort_keys=True): entry_json(entry) for entry in entries}
    rows = saved(list(written), mode_module.stored_section().get(mode_module.OPT_SSH_APPROVED), _listed_text, str, MAX_LOCAL_ENTRIES,
                 opens=True, gone=gone)
    if rows is None:
        raise SettingsRefused(full("ssh_approved", MAX_LOCAL_ENTRIES, unread_approved()).replace("Settings shows", "SSH access shows"))
    return [written.get(row, row) if isinstance(row, str) else row for row in rows]


def _writes_for_a_person(entry: ApprovedEntry, found: frozenset[tuple[str, str]]) -> bool:
    """Whether the helper would write a line for *entry* that lets a person in (not only the
    read-only inspection account) — the same judgement as its ``Control::lets_someone_in``.
    *found*: ``(account, fingerprint)`` of the keys the accounts' own files hold."""
    people = [user for user in entry.users if user != INSPECT_USER]
    if entry.kind == "authority":
        return bool(people) or (not entry.users and entry.origin == "local")
    if entry.public_key and people:
        return True
    return any(fingerprint == entry.fingerprint and user != INSPECT_USER and (not entry.users or user in entry.users)
               for user, fingerprint in found)


def _keys_found(now: float) -> frozenset[tuple[str, str]]:
    """``(account, fingerprint)`` of every plain key the helper last found (empty when it never
    reported: then only entries that carry what they write count — LES-159, the unknown takes the
    branch that never closes sshd)."""
    from .report_part import inventory_part   # lazy: report_part's model is heavier than this module needs
    keys = (inventory_part(now) or {}).get("keys") or []
    return frozenset((str(key.get("user") or ""), str(key.get("fingerprint") or ""))
                     for key in keys if isinstance(key, Mapping) and not key.get("cert_authority"))


def lockout_reason(level: str, approved: Iterable[ApprovedEntry], now: Optional[float] = None) -> Optional[str]:
    """Why *level* with *approved* would lock everyone out (None when it would not): a controlled
    level with no entry still valid that would WRITE a line letting a person in (review round 3,
    E5: an entry that writes nothing — a fingerprint on no account, an inspection-only authority —
    is no way in)."""
    now = time.time() if now is None else now
    if level not in CONTROLLED_LEVELS:
        return None
    alive = [entry for entry in approved if not entry.expires_at or entry.expires_at > now]
    found = _keys_found(now)
    return None if any(_writes_for_a_person(entry, found) for entry in alive) else LOCKOUT


def not_supported() -> Optional[str]:
    """Why SSH access can not be controlled on this system, as a clause; None when the helper can, or has not said."""
    from .report_part import state   # lazy, as in _keys_found
    if (state().get("control") or {}).get("supported") is not False:
        return None
    return f"controlling who logs in over SSH is not supported on {system_words()} yet. Nothing was changed."


def cut_off_reason(raised: Any, caller: Optional[int] = None) -> Optional[str]:
    """Why raising the level to *raised* (an ``Effective``) would cut the person asking off, None
    when it would not. *caller* is the asking request's SSH session (its privileged sshd pid, as
    the helper reports sessions — :func:`.logins.caller_session`): 0 when the request does not come
    through SSH, None when that could not be told — then every unapproved session of this account
    (the one the dashboard runs as) counts as possibly the person's. Only raising to strict or
    maximum is judged; another account's unapproved session (an intruder) never holds the level
    down — it is ended, which is the point."""
    from .logins import own_account, sessions   # lazy: logins reads organisation, which reads this module
    from .organisation import effective
    if raised.level not in CONTROLLED_LEVELS or rank(raised.level) <= rank(effective().level) or caller == 0:
        return None
    unapproved = [session for session in sessions(current=raised) if session.direction == "in" and session.approved is False]
    cut = [session for session in unapproved if (session.pid == caller if caller else session.user == own_account())]
    if not cut:
        return None
    named = "; ".join(f"{session.user or 'an account'} from {session.remote_ip} with "
                      + (f"the key {session.fingerprint}" if session.fingerprint else f"a {session.method or 'login'} not approved")
                      for session in cut[:5])
    if caller is None:   # WHY other words: the session named may be an intruder's, whose key must never be approved (BB-234)
        return (f"SSH access was not raised to {raised.level}: it would end an SSH session that is not approved ({named}), and "
                "Blackbox could not tell whether it is yours. If you do not know this login, do not approve it: raise the level "
                "from a program running on this computer itself, or in an SSH session whose key is approved, and the unknown "
                "login is ended. If it is yours, approve its key first.")
    return (f"SSH access was not raised to {raised.level}: it would end your SSH session ({named}), which is not approved. "
            "Approve that key first, then raise the level.")


def save_settings(level: str, local_entries: Iterable[ApprovedEntry | Mapping[str, Any]], *,
                  caller: Optional[int] = None, remove_unreadable: Sequence[str] = ()) -> SshSettings:
    """Stores *level* and the person's *local_entries* (each checked strictly, the stored entries out of
    force that *remove_unreadable* names taken out: :func:`unread_approved`), after the cut-off
    guard (*caller*: the asking request's SSH session, see :func:`cut_off_reason`) and the lockout
    guard: the entries that would count (the organisation's too, :func:`..effective`) must hold
    one valid entry at a controlled level. Raises :class:`SettingsRefused` (nothing stored)."""
    if level not in LEVELS:
        raise SettingsRefused(f"the level must be one of: {', '.join(LEVELS)}")
    unsupported = not_supported()
    if unsupported and level in CONTROLLED_LEVELS and rank(level) > rank(settings().level):
        raise SettingsRefused(f"SSH access can not be {level} here: {unsupported}")
    entries = _strict_entries(local_entries)
    from .organisation import effective_for   # lazy: organisation reads this module's settings()
    effective = effective_for(SshSettings(level, entries, ()))
    reason = lockout_reason(effective.level, effective.approved) or cut_off_reason(effective, caller)
    if reason:
        raise SettingsRefused(reason)
    section = mode_module.complete_section({mode_module.OPT_SSH_LEVEL: level,
                                            mode_module.OPT_SSH_APPROVED: _rows(entries, remove_unreadable)})
    from ....kernel.settings import write_settings
    result = write_settings({"shields": {mode_module.SHIELD_ID: section}},
                            validators=(lambda _payload: (mode_module.SHIELD_ID, section, []),))
    if not result.get("ok"):
        raise SettingsRefused("; ".join(result.get("errors") or ["the setting could not be saved"]))
    return settings()
