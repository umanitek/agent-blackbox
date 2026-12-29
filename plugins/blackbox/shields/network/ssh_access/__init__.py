"""SSH access — who may log in to this machine over SSH, who is in, and freezing the machine.

Network Shield's feature module for SSH access control (any machine, with or without an
organisation). It always watches SSH (live sessions in and out, the keys that can log in) and
judges them against an approved list, at one of three levels:

* ``flag`` — watch and alert only (default);
* ``strict`` — sshd lets in only approved keys and certificates, passwords are off, unapproved
  sessions are ended; the machine never freezes;
* ``maximum`` — strict, and the machine freezes itself on unapproved access or tampering
  (decided in the root helper). Failed logins NEVER freeze: they are counted, alerted and
  auto-blocked (on at strict and above).

A freeze cuts the network but for what must stay reachable, refuses SSH but for approved keys,
ends the other remote sessions and pauses AI agents (every tool call refused in every mode,
:mod:`.guard`). ``trusted``: the person may lift it; ``full``: only a signed release or the
release code. The root helper applies all of it from the plan (:mod:`.plan_part`) and is the one
that decides a release; this side asks and reads back (:mod:`.report_part`).

Modules: :mod:`.model` the records; :mod:`.keys` keys and entries read strictly;
:mod:`.settings` the person's level and entries (lockout guard); :mod:`.organisation` the
add-on's extension point and what is in force; :mod:`.logins` keys and sessions judged;
:mod:`.freezing` / :mod:`.requests` / :mod:`.frozen_mark` freezing; :mod:`.removals` removing a key;
:mod:`.events` what happened, in words; :mod:`.api` the endpoints.

Usage (an add-on)::

    from ..blackbox.shields.network import ssh_access
    ssh_access.register_organisation_access(lambda: ssh_access.OrganisationAccess(...))
    ssh_access.freeze("full", "organisation", "incident", release_public_key=key_hex, keep_reachable=("203.0.113.5",))
    ssh_access.unfreeze(by="organisation", signature_hex=sig)
    ssh_access.freeze_state()
    ssh_access.control_state()       # sshd's control as the helper measured it (in effect, or why not)
"""

from __future__ import annotations

from typing import Optional

from .events import recent as recent_events
from .freezing import freeze, freeze_parts, freeze_state, unfreeze
from .guard import FROZEN_ID
from .guard import findings as guard_findings
from .keys import fingerprint_of_blob, key_without_comment, parse_public_key
from .logins import inventory, sessions
from .model import (ApprovedEntry, ControlState, Effective, FreezeLevel, FreezeState, Inventory, KeyEntry, Level,
                    OrganisationAccess, Session)
from .organisation import clear_organisation_access, effective, register_organisation_access
from .plan_part import controlled, organisation_reachable, plan_key, plan_part
from .report_part import control_state
from .report_part import record as record_report_part
from .report_part import validate as validate_report_part
from .settings import SettingsRefused, SshSettings, save_settings, settings

__all__ = [
    "FROZEN_ID",
    "ApprovedEntry",
    "ControlState",
    "Effective",
    "FreezeLevel",
    "FreezeState",
    "Inventory",
    "KeyEntry",
    "Level",
    "OrganisationAccess",
    "Session",
    "SettingsRefused",
    "SshSettings",
    "clear_organisation_access",
    "control_state",
    "controlled",
    "effective",
    "fingerprint_of_blob",
    "freeze",
    "freeze_parts",
    "freeze_state",
    "frozen",
    "guard_findings",
    "inventory",
    "key_without_comment",
    "organisation_reachable",
    "parse_public_key",
    "plan_key",
    "plan_part",
    "recent_events",
    "record_report_part",
    "register_organisation_access",
    "save_settings",
    "sessions",
    "settings",
    "unfreeze",
    "validate_report_part",
]


def frozen(now: Optional[float] = None) -> bool:
    """True while this machine is frozen (or a freeze is asked and not yet confirmed)."""
    return freeze_state(now).frozen
