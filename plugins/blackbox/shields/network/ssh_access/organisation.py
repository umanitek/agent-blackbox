"""The organisation that manages this machine, as an add-on supplies it, and what is in force
once its rules and the person's are put together (:func:`effective`).

**Extension point.** The public engine names no organisation and no product: an add-on calls
:func:`register_organisation_access` once with a provider — a callable answering the current
:class:`OrganisationAccess` (None when this machine is not managed). The provider is asked each
time the effective setting is needed; one that raises counts as "no organisation" and is logged
(fail-open: Blackbox never stops working because an add-on broke).

**Rules of combination:**

* the level is the HIGHER of the organisation's (when it sets one) and the person's — an
  organisation's level can not be lowered here;
* the organisation's approved entries always count; the person's own count only when the
  organisation allows local entries (or there is no organisation);
* an entry past its ``expires_at`` or whose fingerprint the organisation revoked never counts.

Usage::

    register_organisation_access(lambda: OrganisationAccess(...))   # inside an add-on
    effective()      # Effective(level="strict", approved=(...), organisation=OrganisationAccess(...))
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from .keys import entry_json, read_entry
from .model import LEVELS, ApprovedEntry, Effective, OrganisationAccess, rank
from .settings import SshSettings, settings

logger = logging.getLogger(__name__)

Provider = Callable[[], Optional[OrganisationAccess]]

_lock = threading.Lock()
_provider: list[Provider] = []


def register_organisation_access(provider: Provider) -> None:
    """Sets the one provider of the organisation's SSH access rules (a later call replaces it)."""
    with _lock:
        _provider[:] = [provider]


def clear_organisation_access() -> None:
    """Forgets the provider (an add-on removed; tests)."""
    with _lock:
        _provider.clear()


def organisation() -> Optional[OrganisationAccess]:
    """The organisation's rules now, None when no add-on supplies any or its provider failed."""
    with _lock:
        provider = _provider[0] if _provider else None
    if provider is None:
        return None
    try:
        found = provider()
    except Exception:   # health: allow BLE001 -- a broken add-on contributes nothing (fail-open)
        logger.warning("blackbox: the organisation's SSH access provider failed", exc_info=True)
        return None
    return found if isinstance(found, OrganisationAccess) else None


def _counts(entry: ApprovedEntry, revoked: frozenset[str], now: float) -> bool:
    return entry.fingerprint not in revoked and (not entry.expires_at or entry.expires_at > now)


def effective_for(local: SshSettings, org: Optional[OrganisationAccess] = None, now: Optional[float] = None,
                  *, ask: bool = True) -> Effective:
    """What is in force for the person's setting *local* and *org* (asked from the provider when
    *ask* and *org* is None)."""
    now = time.time() if now is None else now
    org = organisation() if org is None and ask else org
    level = local.level
    if org is not None and org.level in LEVELS and rank(org.level) > rank(level):
        level = org.level
    revoked = frozenset(org.revoked_fingerprints) if org else frozenset()
    entries: dict[str, ApprovedEntry] = {}
    for supplied in (org.approved if org else ()):
        # Checked like the person's own: an add-on's entry reaches sshd's files only when valid.
        entry = read_entry(entry_json(supplied), origin="organisation") if isinstance(supplied, ApprovedEntry) else None
        if entry is not None and entry.kind == "authority" and not entry.users:
            entry = None   # an organisation authority must name its accounts (review round 3, E4/D4)
        if entry is None:
            logger.warning("blackbox: an organisation SSH access entry is not valid and is ignored")
        elif _counts(entry, revoked, now):
            entries.setdefault(entry.fingerprint, entry)
    if org is None or org.local_entries_allowed:
        for entry in local.entries:
            if _counts(entry, revoked, now):
                entries.setdefault(entry.fingerprint, entry)
    return Effective(level=level, approved=tuple(entries.values()), organisation=org)   # type: ignore[arg-type]


def effective(now: Optional[float] = None) -> Effective:
    """What is in force now: the person's stored setting with the organisation's rules."""
    return effective_for(settings(), now=now)
