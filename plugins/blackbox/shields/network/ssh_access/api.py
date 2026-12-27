"""SSH access's endpoints, merged into Network Shield's API (``/api/shields/network-shield/api/<name>``).
They answer whether or not the shield is on: SSH access and a freeze are not switched off with it.

Reads (``GET``):
  ``ssh-access``  ``level`` (stored) and ``effective_level``, the ``organisation`` (name, level,
                  whether local entries count), ``approved`` (the effective list, each with its
                  origin, the organisation's ``locked``), ``local`` (the person's own entries), the
                  ``inventory`` of keys, the live ``sessions`` in and out, the ``freeze``, what the
                  helper applied (``control``), the lockout refusal if any, and the latest events
  ``freeze``      the freeze alone (small; polled by a companion app's frozen notice): the FreezeState and what
                  it does part by part (FreezeParts: ``agents_paused``, ``network``, ``detail``), as every answer here

Writes (``POST``):
  ``ssh-settings``  ``{"level": "strict", "approved": [<entry>, ...]}`` — the person's level and own
                  entries (lowering the level or approving more waits for the person: :data:`JUDGES`);
                  ``"remove_unreadable": [<text>, ...]`` takes out stored entries out of force (``unreadable`` in the read)
  ``ssh-key-approve``  ``{"fingerprint": "SHA256:…", "users": [...], "label": "…"}`` — approve a key
                  found on this machine (waits for the person)
  ``ssh-key-unapprove`` ``{"fingerprint": …}`` — drop the person's approval of a key
  ``ssh-key-remove``  ``{"fingerprint": …, "user": …}`` — have the helper take that line out of the
                  account's ``authorized_keys`` (Blackbox never creates keys; it can remove one)
  ``freeze``      ``{"level": "trusted", "reason": "…", "auto_release_seconds": 0}`` — freeze by the person
  ``unfreeze``    ``{"by": "local"}``, ``{"by": "code", "release_code": "…"}`` or ``{"by": "organisation",
                  "signature_hex", "command_id", "expires_at", "machine_id"}`` → FreezeState; 403 when
                  it can not lift this freeze (a local release waits for the person)

Usage::

    READS, WRITES, JUDGES    # merged by ``network.api``
"""

from __future__ import annotations

import time
from dataclasses import asdict
from typing import Any, Callable, Mapping

from ...shield_api import ShieldApiError, ShieldContext
from . import events, freezing, removals, report_part
from .logins import caller_session, inventory, sessions
from .keys import entry_json, normalise_fingerprint, read_entry
from .model import LEVELS, FreezeState, rank
from .organisation import effective
from .settings import SettingsRefused, lockout_reason, not_supported, save_settings, settings, unread_approved

MAX_EVENTS_SHOWN = 30


def view(_context: Any = None, _params: Any = None) -> dict[str, Any]:
    """The SSH access panel's whole read."""
    now = time.time()
    stored, current = settings(), effective(now)
    org = current.organisation
    reported = report_part.state(now)
    return {
        "level": stored.level, "effective_level": current.level, "levels": list(LEVELS),
        "organisation": {"name": org.name, "level": org.level, "local_entries_allowed": org.local_entries_allowed} if org else None,
        # The EFFECTIVE list (each with its origin; the organisation's are locked) and the person's own.
        "approved": [{**entry_json(entry), "locked": entry.origin == "organisation"} for entry in current.approved],
        "local": [entry_json(entry) for entry in stored.entries],
        "problems": list(stored.problems),
        "unreadable": [entry.as_json() for entry in unread_approved()],   # each out of force, with its Remove button
        "inventory": asdict(inventory(now, current)),
        "sessions": [asdict(session) for session in sessions(now, current)],
        "freeze": _shown(freezing.freeze_state(now)),
        "control": {**(reported.get("control") or {}), "level": reported.get("level"), "fresh": reported["fresh"]},
        "refused": lockout_reason(current.level, current.approved, now),
        "events": events.recent(MAX_EVENTS_SHOWN),
    }


def _settings_write(body: Mapping[str, Any], context: Any = None) -> dict[str, Any]:
    level, entries = body.get("level", settings().level), body.get("approved", [entry_json(e) for e in settings().entries])
    gone = body.get("remove_unreadable", [])
    if not isinstance(entries, list):
        raise ShieldApiError(400, "approved must be a list of the person's own entries")
    if not isinstance(gone, list) or not all(isinstance(text, str) for text in gone):
        raise ShieldApiError(400, "remove_unreadable must be a list of the stored entries' texts")
    try:
        save_settings(str(level), entries, caller=caller_session(getattr(context, "peer", None)), remove_unreadable=gone)
    except SettingsRefused as refused:
        raise ShieldApiError(400, str(refused)) from None
    return view()


def _approve(body: Mapping[str, Any]) -> dict[str, Any]:
    fingerprint = normalise_fingerprint(body.get("fingerprint"))
    if fingerprint is None:
        raise ShieldApiError(400, "fingerprint must be a SHA256 key fingerprint")
    unsupported = not_supported()
    if unsupported:
        raise ShieldApiError(400, f"Keys can not be approved here: {unsupported}")
    found = [key for key in inventory().keys if key.fingerprint == fingerprint]
    if not found:
        raise ShieldApiError(404, "No key with that fingerprint can log in here.")
    entry = read_entry({"fingerprint": fingerprint, "kind": "authority" if found[0].cert_authority else "key",
                        "users": body.get("users") or [], "label": body.get("label") or found[0].comment[:80]})
    if entry is None or entry.kind == "authority":
        raise ShieldApiError(400, "That entry is not valid (an authority is approved with its public key in ssh-access-settings).")
    kept = [entry_json(e) for e in settings().entries if e.fingerprint != fingerprint]
    return _settings_write({"approved": [*kept, entry_json(entry)]})


def _unapprove(body: Mapping[str, Any]) -> dict[str, Any]:
    fingerprint = normalise_fingerprint(body.get("fingerprint"))
    return _settings_write({"approved": [entry_json(e) for e in settings().entries if e.fingerprint != fingerprint]})


def _remove(body: Mapping[str, Any]) -> dict[str, Any]:
    removals.ask(body.get("user"), body.get("fingerprint"))
    return {"requested": True}


def _shown(state: FreezeState) -> dict[str, Any]:
    """A freeze as every answer gives it: the state, and what it does part by part."""
    return {**asdict(state), **asdict(freezing.freeze_parts(state))}


def _freeze(body: Mapping[str, Any]) -> dict[str, Any]:
    state = freezing.freeze(str(body.get("level") or "trusted"), "local", str(body.get("reason") or "frozen by the person"),
                            auto_release_seconds=body.get("auto_release_seconds", 0))
    return _shown(state)


def _unfreeze(body: Mapping[str, Any]) -> dict[str, Any]:
    # An organisation's release (signature, command, expiry, machine) is accepted here too, so a
    # responder can paste the one the organisation's server made (review round 3, E11).
    expires_at = body.get("expires_at", 0)
    return _shown(freezing.unfreeze(by=str(body.get("by") or "local"), release_code=str(body.get("release_code") or ""),
                                    signature_hex=str(body.get("signature_hex") or ""), command_id=str(body.get("command_id") or ""),
                                    expires_at=expires_at if type(expires_at) is int else -1, machine_id=str(body.get("machine_id") or "")))


def _settings_weakening(body: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    level = body.get("level")
    if isinstance(level, str) and level in LEVELS and rank(level) < rank(settings().level):
        out.append(f"Lower SSH access from {settings().level} to {level}")
    entries = body.get("approved")
    if isinstance(entries, list):
        known = {entry.fingerprint: entry_json(entry) for entry in settings().entries}
        for raw in entries:
            entry = read_entry(raw) if isinstance(raw, Mapping) else None
            if entry is not None and known.get(entry.fingerprint) != entry_json(entry):
                out.append(f"Let the {entry.kind} {entry.fingerprint} log in over SSH" + (f" ({entry.label})" if entry.label else ""))
    return out


def _approve_weakening(body: Mapping[str, Any]) -> list[str]:
    return [f"Let the key {body.get('fingerprint') or '(unnamed)'} log in over SSH"]


def _unfreeze_weakening(_body: Mapping[str, Any]) -> list[str]:
    return ["Unfreeze this computer (its network, SSH and AI agents work again)"] if freezing.freeze_state().frozen else []


def _write(action: Callable[[Mapping[str, Any]], Any]) -> Callable[[ShieldContext, Mapping[str, Any]], Any]:
    def write(_context: ShieldContext, body: Mapping[str, Any]) -> Any:
        return action(body)
    return write


def freeze_view(_context: Any = None, _params: Any = None) -> dict[str, Any]:
    """The freeze alone (small: a companion app polls it to show or take down its notice)."""
    return _shown(freezing.freeze_state())


def _settings_endpoint(context: ShieldContext, body: Mapping[str, Any]) -> Any:
    return _settings_write(body, context)


READS = {"ssh-access": view, "freeze": freeze_view}
WRITES = {"ssh-settings": _settings_endpoint, "ssh-key-approve": _write(_approve),
          "ssh-key-unapprove": _write(_unapprove), "ssh-key-remove": _write(_remove),
          "freeze": _write(_freeze), "unfreeze": _write(_unfreeze)}
JUDGES = {"ssh-settings": _settings_weakening, "ssh-key-approve": _approve_weakening, "unfreeze": _unfreeze_weakening}
#: What a held approval never binds: the organisation's release code (the shield checks it on apply).
UNBOUND = {"unfreeze": frozenset({"release_code"})}
