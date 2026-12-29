"""The freeze and unfreeze requests waiting for the root helper (``network-shield/ssh-requests.json``,
Blackbox's own folder, mode 0600).

A freeze request is carried in every plan until the helper reports that freeze (then it is
dropped: the release code's hash and key then live only in the helper's root state). An unfreeze
request is one-shot: carried for :data:`REQUEST_SECONDS`, each with its own id so the helper acts on
it once. Bounded and tiny: one of each at most.

Usage::

    ask_freeze(state, code_hash, public_key, reachable)
    pending_freeze(now)          # FreezeState, or None
    plan_requests(now)           # what the plan carries
"""

from __future__ import annotations

import contextlib
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ....kernel import constants
from ....kernel.bounded_files import narrow_mode, read_json_object, write_json_object
from .model import FREEZE_BY, FREEZE_LEVELS, FreezeState

#: How long an unfreeze request is carried before it lapses (the helper reads the plan every few seconds).
REQUEST_SECONDS = 120
#: The unfreeze request's fields as the helper reads them (helper ``UnfreezeRequest``), with defaults.
UNFREEZE_FIELDS = (("request_id", ""), ("freeze_id", ""), ("by", ""), ("signature_hex", ""), ("release_code", ""),
                   ("command_id", ""), ("expires_at", 0), ("machine_id", ""))
#: How long a freeze request is carried while no helper confirms it (a helper away keeps it asked).
FREEZE_REQUEST_SECONDS = 30 * 24 * 3600
#: The helper reads a release time already past as "none", so it would hold that freeze for ever, and it acts on a plan
#: it read up to 15 s before (its ``PLAN_EVERY``): a request is handed over until this long before its own release
#: time (two plan reads), or until half its time has gone for a shorter one.
HAND_OVER_MARGIN_SECONDS = 30
#: The person's alone: a request can hold a release code. The helper never reads the file (its plan carries the requests).
PRIVATE = 0o600
_lock = threading.Lock()


@dataclass(frozen=True)
class ReleaseMaterial:
    """What lifts a freeze held only here (no helper): the code's SHA-256 and the release key."""

    code_hash: str
    public_key: str


def _path() -> Any:
    return constants.blackbox_home() / "network-shield" / "ssh-requests.json"


def _read() -> dict[str, Any]:
    return read_json_object(_path()) or {}


def _write(state: dict[str, Any]) -> None:
    write_json_object(_path(), state, what="SSH access's freeze requests", mode=PRIVATE)


def ask_freeze(state: FreezeState, code_hash: str, public_key: str, reachable: tuple[str, ...],
               order: Optional[Mapping[str, Any]] = None, *, keep_lift: bool = False) -> None:
    """Records the freeze request for *state* (replacing any earlier one not yet taken). *order*:
    an organisation's signed order (``command_id``, ``order_expires_at``, ``auto_release_seconds``,
    ``order_signature``), checked by the root helper where an organisation is pinned. An older lift is
    dropped, waiting or remembered: this freeze is the newer word. Kept: a waiting one with *keep_lift*,
    and a remembered release of a full freeze when *state* is not a full one itself."""
    with _lock:
        held = _read()
        held["freeze"] = {"freeze_id": state.freeze_id, "level": state.level, "by": state.by, "reason": state.reason,
                          "since": state.since, "auto_release_at": state.auto_release_at, "organisation": state.organisation,
                          "release_code_hash": code_hash, "release_public_key": public_key, "keep_reachable": list(reachable),
                          **dict(order or {})}
        if not keep_lift:
            held.pop("unfreeze", None)
        if state.level == "full" or (held.get("lifted") or {}).get("level") != "full":
            held.pop("lifted", None)
        _write(held)


def lift_asked_for() -> str:
    """The id of the freeze whose lift is on its way to the helper ("" when none is). Lapsed or not: the helper
    may have read it already, and only its answer (:func:`answered`) says it is done with it."""
    raw = _read().get("unfreeze")
    return str(raw.get("freeze_id") or "") if isinstance(raw, dict) else ""


def drop_lift() -> None:
    """Takes back the lift still on its way (a newer freeze was asked)."""
    with _lock:
        held = _read()
        if held.pop("unfreeze", None) is not None:
            _write(held)


def _freeze_request(now: float) -> Optional[dict[str, Any]]:
    raw = _read().get("freeze")
    if not isinstance(raw, dict) or raw.get("level") not in FREEZE_LEVELS or raw.get("by") not in FREEZE_BY:
        return None
    ends = float(raw.get("auto_release_at") or 0)
    return raw if now - float(raw.get("since") or 0) < FREEZE_REQUEST_SECONDS and not (ends and now >= ends) else None


def _handed_over(now: float) -> Optional[dict[str, Any]]:
    """The freeze request as the plan carries it: None from :data:`HAND_OVER_MARGIN_SECONDS` before its release time."""
    raw = _freeze_request(now)
    ends = float(raw.get("auto_release_at") or 0) if raw else 0.0
    if raw is None or not ends:
        return raw
    return raw if now < ends - min(HAND_OVER_MARGIN_SECONDS, (ends - float(raw.get("since") or 0)) / 2) else None


def end_lapsed(now: float) -> None:
    """Drops a freeze request whose own release time has come. A trusted one's lift is remembered, ``by`` "timer": a
    helper that read it before and takes it after its time holds it without an end, and is then sent that lift."""
    with _lock:
        held = _read()
        raw = held.get("freeze")
        ends = float(raw.get("auto_release_at") or 0) if isinstance(raw, dict) else 0.0
        if not ends or now < ends:
            return
        held.pop("freeze")
        if raw.get("level") == "trusted" and "lifted" not in held:
            held["lifted"] = {"freeze_id": str(raw.get("freeze_id") or ""), "level": "trusted", "request_id": secrets.token_hex(8),
                              "by": "timer", "signature_hex": "", "release_code": "", "at": now}
        _write(held)


def pending_freeze(now: Optional[float] = None) -> Optional[FreezeState]:
    """The freeze asked for and not yet taken by the helper (never in effect), or None (also once its release time came)."""
    raw = _freeze_request(time.time() if now is None else now)
    if raw is None:
        return None
    return FreezeState(frozen=True, freeze_id=str(raw["freeze_id"]), level=raw["level"], by=raw["by"],
                       reason=str(raw.get("reason") or ""), trigger="", since=float(raw.get("since") or 0),
                       auto_release_at=float(raw.get("auto_release_at") or 0), organisation=str(raw.get("organisation") or ""),
                       in_effect=False)


def release_material(freeze_id: str) -> ReleaseMaterial:
    """The release code hash and key of the freeze request *freeze_id* ("" each when none)."""
    raw = _read().get("freeze")
    if not isinstance(raw, dict) or raw.get("freeze_id") != freeze_id:
        return ReleaseMaterial("", "")
    return ReleaseMaterial(str(raw.get("release_code_hash") or ""), str(raw.get("release_public_key") or ""))


def ask_unfreeze(freeze_id: str, by: str, signature_hex: str, release_code: str, release: Optional[Mapping[str, Any]] = None,
                 request_id: Optional[str] = None) -> None:
    """Records a one-shot unfreeze request for the helper. *release*: what a v2 release is bound to
    (``command_id``, ``expires_at``, ``machine_id``). *request_id*: a remembered lift re-sends with its OWN id so the
    helper acts on it once and ``answered`` names it (BB-412); a fresh ask gets a new id."""
    with _lock:
        held = _read()
        held["unfreeze"] = {"request_id": request_id or secrets.token_hex(8), "freeze_id": freeze_id, "by": by,
                            "signature_hex": signature_hex, "release_code": release_code, "at": time.time(), **dict(release or {})}
        _write(held)


def taken(freeze_id: str) -> None:
    """The helper holds (or held) *freeze_id*: its freeze request is no longer needed here."""
    with _lock:
        held = _read()
        if isinstance(held.get("freeze"), dict) and held["freeze"].get("freeze_id") == freeze_id:
            held.pop("freeze")
            _write(held)


def answered(request_id: str) -> None:
    """The helper acted on unfreeze request *request_id* (lifted, or refused): it is not carried again."""
    with _lock:
        held = _read()
        if isinstance(held.get("unfreeze"), dict) and held["unfreeze"].get("request_id") == request_id:
            held.pop("unfreeze")
            _write(held)


def clear(freeze_id: str) -> None:
    """Drops every request about *freeze_id* (lifted here, without a helper)."""
    with _lock:
        held = _read()
        for key in ("freeze", "unfreeze"):
            if isinstance(held.get(key), dict) and held[key].get("freeze_id") == freeze_id:
                held.pop(key)
        _write(held)


def remember_lift(freeze_id: str, level: str, by: str, signature_hex: str, release_code: str,
                  release: Optional[Mapping[str, Any]] = None) -> None:
    """Remembers a freeze lifted HERE while no helper held it, so the unfreeze is sent again if the helper comes back
    still holding it (BB-412). *level*: the level lifted, so the re-send stops if an organisation's order raised the
    held freeze to another level keeping its id. One request id, so the helper acts on it once; :func:`forget_lift`
    drops it once the helper answered it or holds that freeze no longer. The release material lives in this 0600 file
    only until then (as a one-shot unfreeze request already does)."""
    with _lock:
        held = _read()
        held["lifted"] = {"freeze_id": freeze_id, "level": level, "request_id": secrets.token_hex(8), "by": by,
                          "signature_hex": signature_hex, "release_code": release_code, "at": time.time(), **dict(release or {})}
        _write(held)


def remembered_lift(freeze_id: str) -> Optional[dict[str, Any]]:
    """The remembered lift for *freeze_id* (its release material, to send the unfreeze again), or None."""
    raw = _read().get("lifted")
    return dict(raw) if isinstance(raw, dict) and raw.get("freeze_id") == freeze_id else None


def forget_lift(reported_id: str, now: float) -> None:
    """Drops the remembered lift once it is done: the helper's report names that freeze (*reported_id*) and the caller
    sent no lift for it. A report naming another freeze, or none, may be from before the helper took the lifted one out
    of a plan it had read already: the lift is then kept for :data:`REQUEST_SECONDS`, so that freeze does not stand."""
    with _lock:
        held = _read()
        lifted = held.get("lifted")
        if isinstance(lifted, dict) and lifted.get("freeze_id") != reported_id and now - float(lifted.get("at") or 0) < REQUEST_SECONDS:
            return
        if held.pop("lifted", None) is not None:
            _write(held)


def note_refused(freeze_id: str, by: str) -> None:
    """Records a refused release made here (the helper records its own): ``freeze_release_refused``."""
    from . import events
    events.note({"kind": "freeze_release_refused", "ts": time.time(), "freeze_id": freeze_id, "by": by})


def plan_requests(now: Optional[float] = None) -> dict[str, Any]:
    """``{"request": {...} | None, "unfreeze": {...} | None}`` for the plan."""
    now = time.time() if now is None else now
    # WHY here: a file from a version that wrote it readable by all keeps that mode until the next freeze or lift,
    # maybe never; the plan is asked every few seconds.
    with contextlib.suppress(OSError):
        narrow_mode(_path(), PRIVATE)
    held = _read()
    unfreeze = held.get("unfreeze")
    fresh = isinstance(unfreeze, dict) and now - float(unfreeze.get("at") or 0) < REQUEST_SECONDS
    return {"request": _handed_over(now),
            "unfreeze": {key: unfreeze.get(key, default) for key, default in UNFREEZE_FIELDS} if fresh else None}
