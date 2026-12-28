"""What the root helper reports about SSH access — validated strictly, kept bounded, read back.

In the enforcer report, under its own key (an older plugin ignores it; helper/PLAN.md)::

    "ssh_access": {
      "level": "strict",                                   # the level the helper applied
      "control": {"supported": true, "applied": true, "in_effect": true, "error": null},
      "inventory": {"keys": [{"user": "ops", "fingerprint": "SHA256:…", "key_type": "ssh-ed25519",
                              "comment": "laptop", "file": "/home/ops/.ssh/authorized_keys",
                              "cert_authority": false}],
                    "complete": true, "reason": "", "read_at": 1795219000},
      "freeze": {"supported": true, "frozen": true, "freeze_id": "<32 hex>", "level": "full", "by": "auto",
                 "reason": "…", "trigger": "unapproved_key", "since": 1795219000, "auto_release_at": 0,
                 "organisation": "Acme", "in_effect": true, "error": null},
      "answered": ["<request id>"],                        # unfreeze requests acted on, and freeze
                                                         # requests taken without being held by their id
      "events": [{"kind": "freeze_started", "ts": 1795219000, …}]
    }

One bad item refuses the whole report (a confused helper is noticed, not half-believed). Never a
key itself: fingerprints, types and capped comments only. Kept in Blackbox's folder
(``network-shield/ssh-access.json``): the latest part and the events (newest first, bounded).
Recording it also settles the requests (:mod:`.requests`) and the frozen mark (:mod:`.frozen_mark`).
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from typing import Any, Mapping, Optional

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from ...shield_api import ShieldApiError
from . import frozen_mark, removals, requests
from .events import EVENT_FIELDS, KINDS, MAX_EVENTS, keep
from .keys import FINGERPRINT, KEY_TYPES
from .model import CONTROLLED_LEVELS, FREEZE_BY, FREEZE_LEVELS, LEVELS, ControlState, FreezeState

MAX_KEYS = 2000
MAX_EVENTS_PER_REPORT = 200
MAX_ANSWERED = 16
#: A report older than this no longer proves anything is in effect.
STALE_AFTER_SECONDS = 180
FREEZE_ID = re.compile(r"^[0-9a-f]{32}$")
#: An answered id: an unfreeze request's (16 hex) or a freeze request's the helper took without holding it
#: under that id (32 hex: an organisation's order that raised a held freeze, live round 4).
REQUEST_ID = re.compile(r"^(?:[0-9a-f]{16}|[0-9a-f]{32})$")
MACHINE_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TEXT = re.compile(r"^[\x20-\x7e]{0,200}$")
_USER = re.compile(r"^[A-Za-z0-9._@+$-]{0,64}$")
_PATH = re.compile(r"^(/[\x20-\x7e]{0,511})?$")
_lock = threading.Lock()


def _path() -> Any:
    return constants.blackbox_home() / "network-shield" / "ssh-access.json"


def _refuse(message: str) -> ShieldApiError:
    return ShieldApiError(400, f"ssh_access: {message}")


def _text(value: Any, field: str, pattern: re.Pattern[str] = _TEXT) -> str:
    text = "" if value is None else value
    if not isinstance(text, str) or not pattern.match(text):
        raise _refuse(f"{field} is not in the expected form")
    return text


def _flag(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise _refuse(f"{field} must be true or false")
    return value


def _time(value: Any, field: str, now: float) -> float:
    if type(value) not in (int, float) or not 0 <= value <= 4_102_444_800:
        raise _refuse(f"{field} must be a time in seconds")
    return float(value) if field == "auto_release_at" else float(min(now, value))


def _key(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _refuse("each key is an object")
    fingerprint = _text(raw.get("fingerprint"), "a fingerprint")
    if not FINGERPRINT.match(fingerprint) or raw.get("key_type") not in KEY_TYPES:
        raise _refuse("a key needs a SHA256 fingerprint and a known key type")
    return {"user": _text(raw.get("user"), "a user", _USER), "fingerprint": fingerprint, "key_type": raw["key_type"],
            "comment": _text(raw.get("comment"), "a comment")[:120], "file": _text(raw.get("file"), "a file", _PATH),
            "cert_authority": _flag(raw.get("cert_authority", False), "cert_authority")}


def _inventory(raw: Any, now: float) -> Optional[dict[str, Any]]:
    if raw is None:
        return None
    if not isinstance(raw, dict) or not isinstance(raw.get("keys"), list) or len(raw["keys"]) > MAX_KEYS:
        raise _refuse(f"inventory holds a list of at most {MAX_KEYS} keys")
    return {"keys": [_key(item) for item in raw["keys"]], "complete": _flag(raw.get("complete"), "complete"),
            "reason": _text(raw.get("reason"), "reason"), "read_at": _time(raw.get("read_at", now), "read_at", now)}


def _status(raw: Any, field: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _refuse(f"{field} is an object")
    error = raw.get("error")
    if error is not None and not isinstance(error, str):
        raise _refuse(f"{field}.error is text or null")
    status = {"supported": _flag(raw.get("supported", True), f"{field}.supported"), "applied": _flag(raw.get("applied", False), f"{field}.applied"),
              "in_effect": _flag(raw.get("in_effect", False), f"{field}.in_effect"), "error": " ".join(error.split())[:200] if error else None}
    if "inspections" in raw:   # control only: sshd holds the organisation's read-only inspection rule
        status["inspections"] = _flag(raw["inspections"], f"{field}.inspections")
    return status


def _organisation(raw: Any) -> Optional[dict[str, Any]]:
    """The helper's word on the organisation root pinned: pinned, this machine's id there, the
    statement held (its issue time) and why a statement was not taken."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise _refuse("organisation is an object")
    machine, issued, error = raw.get("machine_id"), raw.get("issued_at"), raw.get("error")
    if (machine is not None and not (isinstance(machine, str) and MACHINE_ID.match(machine))) \
            or (issued is not None and (type(issued) is not int or issued < 0)) or (error is not None and not isinstance(error, str)):
        raise _refuse("organisation holds pinned, machine_id, issued_at and error")
    return {"pinned": _flag(raw.get("pinned", False), "organisation.pinned"), "machine_id": machine, "issued_at": issued,
            "error": " ".join(error.split())[:200] if error else None}


def _freeze(raw: Any, now: float) -> Optional[dict[str, Any]]:
    if raw is None:
        return None
    status = _status(raw, "freeze")
    frozen = _flag(raw.get("frozen"), "freeze.frozen")
    if not frozen:
        return {**status, "frozen": False, "freeze_id": _text(raw.get("freeze_id"), "freeze_id") if raw.get("freeze_id") else ""}
    if not FREEZE_ID.match(str(raw.get("freeze_id") or "")) or raw.get("level") not in FREEZE_LEVELS or raw.get("by") not in FREEZE_BY:
        raise _refuse("a freeze names its 128-bit id, its level and who froze it")
    return {**status, "frozen": True, "freeze_id": raw["freeze_id"], "level": raw["level"], "by": raw["by"],
            "reason": _text(raw.get("reason"), "reason"), "trigger": _text(raw.get("trigger"), "trigger"),
            "since": _time(raw.get("since", now), "since", now), "auto_release_at": _time(raw.get("auto_release_at", 0), "auto_release_at", now),
            "organisation": _text(raw.get("organisation"), "organisation")[:80]}


def _event(raw: Any, now: float) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("kind") not in KINDS:
        raise _refuse(f"each event's kind is one of {', '.join(KINDS)}")
    event: dict[str, Any] = {"kind": raw["kind"], "ts": _time(raw.get("ts", now), "ts", now)}
    for field in EVENT_FIELDS:
        if field in raw and raw[field] not in (None, ""):
            event[field] = _text(raw[field], field)
    if event.get("remote_ip"):
        try:
            event["remote_ip"] = str(ipaddress.ip_address(event["remote_ip"]))
        except ValueError:
            raise _refuse("remote_ip is not an IP address") from None
    return event


def validate(raw: Any, now: float) -> Optional[dict[str, Any]]:
    """The validated ``ssh_access`` part of a report (None when absent); raises 400 on anything invalid."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or raw.get("level", "flag") not in LEVELS:
        raise _refuse(f"must be an object whose level is one of {', '.join(LEVELS)}")
    events, answered = raw.get("events", []), raw.get("answered", [])
    if not isinstance(events, list) or len(events) > MAX_EVENTS_PER_REPORT:
        raise _refuse(f"events is a list of at most {MAX_EVENTS_PER_REPORT}")
    if not isinstance(answered, list) or len(answered) > MAX_ANSWERED or not all(REQUEST_ID.match(str(item)) for item in answered):
        raise _refuse(f"answered lists at most {MAX_ANSWERED} request ids")
    return {"level": raw.get("level", "flag"), "control": _status(raw.get("control") or {}, "control"),
            "inventory": _inventory(raw.get("inventory"), now), "freeze": _freeze(raw.get("freeze"), now),
            "answered": list(answered), "events": [_event(item, now) for item in events],
            "organisation": _organisation(raw.get("organisation"))}


def record(part: Optional[dict[str, Any]], now: float) -> None:
    """Keeps a validated part, then settles the requests and the frozen mark from it."""
    if part is None:
        return
    with _lock:
        state = read_json_object(_path()) or {}
        state.update({key: part[key] for key in ("level", "control", "inventory", "freeze", "organisation")}, at=now)
        write_json_object(_path(), state, what="SSH access's helper report")
    # BB-425: stamp a freeze-start record with whether the network was closed, from the helper's own word
    # (``freeze.supported`` False on a system that can not close it, e.g. macOS), so the record reads true
    # for this machine instead of always "the network is cut" (:func:`events.text_of`).
    freeze_status = part.get("freeze") or {}
    network_open = freeze_status.get("supported") is False
    for event in part["events"]:
        if event.get("kind") == "freeze_started":
            event["network_open"] = network_open
    keep(part["events"])
    for request_id in part["answered"]:
        requests.answered(request_id)
        requests.taken(request_id)
    removals.answered(part["answered"])
    held = part["freeze"]
    requests.end_lapsed(now)   # before ``taken``: a freeze reported only now may have been taken after its own time
    if held and held.get("freeze_id"):
        requests.taken(held["freeze_id"])
    # BB-412: a freeze lifted here while the helper was away is remembered; if the helper comes back still holding it
    # AT THE SAME LEVEL, send the unfreeze again (one request id, so the helper acts on it once). Forget it once the
    # helper answered that request (and still holds the freeze: a refused lift), or holds the freeze no longer, or an
    # order raised it to another level keeping its id (a local lift can not lift that) — so it is never sent on and on.
    held_id = str(held["freeze_id"]) if held and held.get("frozen") and held.get("freeze_id") else ""
    resend = requests.remembered_lift(held_id) if held_id else None
    if resend is not None and resend.get("by") == "timer" and held.get("auto_release_at"):
        resend = None   # the helper holds it WITH an end (an order's time starts when it is taken): that one counts
    if resend is not None and resend.get("level") == str(held.get("level") or "") and resend.get("request_id") not in part["answered"]:
        requests.ask_unfreeze(resend["freeze_id"], str(resend.get("by") or ""), str(resend.get("signature_hex") or ""),
                              str(resend.get("release_code") or ""),
                              {key: resend[key] for key in ("command_id", "expires_at", "machine_id") if key in resend},
                              request_id=str(resend.get("request_id") or "") or None)
    else:
        requests.forget_lift(str((held or {}).get("freeze_id") or ""), now)
    # A report of no freeze is a FreezeState too (truthy): read ``frozen``, or a freeze still waiting for the helper is
    # missed and the agents run until the helper takes it.
    reported = freeze(now)
    if reported is not None and reported.frozen:
        frozen_mark.put(reported)
    else:
        frozen_mark.sync_waiting(requests.pending_freeze(now))


def lifted_here(freeze_id: str) -> None:
    """Freeze *freeze_id* was lifted without the helper (silent or removed): its last report no longer says frozen.
    WHY: a report never replaced kept the machine "frozen" after the lift, and the next freeze then paused nobody.
    A helper that comes back still holding it reports so, and is believed (:func:`record`)."""
    with _lock:
        kept = read_json_object(_path()) or {}
        held = kept.get("freeze")
        if isinstance(held, dict) and held.get("frozen") and held.get("freeze_id") == freeze_id:
            kept["freeze"] = {"supported": held.get("supported", True), "applied": False, "in_effect": False, "error": None,
                              "frozen": False, "freeze_id": freeze_id}
            write_json_object(_path(), kept, what="SSH access's helper report")


def state(now: Optional[float] = None) -> dict[str, Any]:
    """The last part kept, with ``fresh`` (the helper reported lately)."""
    now = time.time() if now is None else now
    kept = read_json_object(_path()) or {}
    return {**kept, "fresh": bool(kept) and now - float(kept.get("at") or 0) < STALE_AFTER_SECONDS}


def freeze(now: Optional[float] = None) -> Optional[FreezeState]:
    """The freeze the helper last reported (None when it reported none). A stale report keeps a
    freeze it held but never reads in effect (LES-166)."""
    kept = state(now)
    raw: Mapping[str, Any] = kept.get("freeze") or {}
    if not raw:
        return None
    if not raw.get("frozen"):
        return FreezeState(frozen=False, freeze_id=str(raw.get("freeze_id") or ""), level="trusted", by="local", reason="",
                           trigger="", since=0.0, auto_release_at=0.0, organisation="", in_effect=False)
    return FreezeState(frozen=True, freeze_id=raw["freeze_id"], level=raw["level"], by=raw["by"], reason=raw.get("reason", ""),
                       trigger=raw.get("trigger", ""), since=float(raw.get("since") or 0), auto_release_at=float(raw.get("auto_release_at") or 0),
                       organisation=raw.get("organisation", ""), in_effect=bool(raw.get("in_effect")) and kept["fresh"])


def control_state(now: Optional[float] = None) -> ControlState:
    """sshd's control as the helper last reported it; ``in_effect`` None once that report is stale
    or when none came yet (unknown, never "in effect": LES-159, LES-166)."""
    kept = state(now)
    control: Mapping[str, Any] = kept.get("control") or {}
    frozen = bool((kept.get("freeze") or {}).get("frozen"))
    measured = kept["fresh"] and bool(control)
    return ControlState(controlled=kept.get("level") in CONTROLLED_LEVELS or frozen,
                        in_effect=bool(control.get("in_effect")) if measured else None,
                        error=str(control.get("error") or ""),
                        organisation_error=str((kept.get("organisation") or {}).get("error") or ""))


def helper_holds(freeze_id: str, now: Optional[float] = None) -> bool:
    """True when a fresh helper report holds *freeze_id* (so the helper, not this side, decides its release)."""
    kept = state(now)
    raw = kept.get("freeze") or {}
    return kept["fresh"] and raw.get("frozen") is True and raw.get("freeze_id") == freeze_id


def inventory_part(now: Optional[float] = None) -> Optional[Mapping[str, Any]]:
    """The inventory last reported, None when the helper never reported one."""
    return state(now).get("inventory")
