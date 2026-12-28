"""Freezing this machine and lifting a freeze — asked here, decided and held by the root helper.

The freeze itself lives ONLY in the helper's root state (the person's own processes can not lift
it by editing a file). This side writes REQUESTS the helper's plan carries (:mod:`.plan_part`):

* :func:`freeze` — a freeze request with a new 128-bit id; the helper takes it unless it is frozen
  already, cuts the network to *keep_reachable*, refuses SSH but for approved keys and ends the
  other remote sessions. AI agents pause AT ONCE through the frozen mark (:mod:`.frozen_mark`):
  every tool call is refused in every mode, before the helper has even read the request.
* :func:`unfreeze` — an unfreeze request, one-shot (it expires after :data:`REQUEST_SECONDS`). A
  ``trusted`` freeze lifts for ``local``; a ``full`` one only for the freeze's release key's v2
  release (:func:`release_message`: an ed25519 signature bound to the machine, the freeze, the
  organisation's command and an expiry) or the release code whose hash (:func:`release_code_hash`)
  the freeze holds. The HELPER checks it; refusing ``local`` for a full freeze here too only
  answers sooner. The v1 release (the freeze id alone: any machine, forever) is retired.

Where root pinned an organisation's key, the helper also takes a freeze ``by: organisation`` only
with that organisation's signed ORDER (*command_id*, *order_expires_at*, *order_signature*), and
raises a held ``trusted`` freeze to the ordered ``full`` one.

Without the helper (not installed) a freeze pauses the agents only: it is held in the request,
reads ``in_effect=False``, and :func:`unfreeze` checks the release here (there is no root side to
ask). A helper that took a freeze and then went silent or was removed is the same case: a ``trusted``
freeze lifts here, and the helper's last report is marked lifted. Known limit: a ``full`` freeze does not,
even for the right release, because its key and code hash went to the helper's root state; it lifts once
the helper runs again (install it again). Host names in *keep_reachable* are resolved when the freeze is asked (DNS stays closed
while frozen, so they could not be resolved later).

Usage::

    state = freeze("full", "organisation", "incident 42", release_code_hash=h, keep_reachable=("203.0.113.5",))
    unfreeze(by="code", release_code="…")      # FreezeState (still frozen until the helper confirms)
    freeze_state()
    freeze_parts(freeze_state()).network       # what it really does: "in_effect", "not_supported", ...
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import socket
import time
from typing import Iterable, Optional

from ....kernel.secret_compare import same_secret
from ...shield_api import ShieldApiError
from ..mode import normalise_source
from . import frozen_mark, report_part, requests
from .model import FREEZE_BY, FREEZE_LEVELS, NOT_FROZEN, UNFREEZE_BY, FreezeParts, FreezeState

RELEASE_PREFIX = "blackbox-release-v2:"
#: What a release code is hashed with (the organisation's server makes the hash the same way).
RELEASE_CODE_PREFIX = b"blackbox-release:"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE = re.compile(r"^[0-9a-f]{128}$")
MAX_REASON = 200
MAX_REACHABLE = 32
#: The longest automatic release a freeze may ask for (30 days).
MAX_AUTO_RELEASE_SECONDS = 30 * 24 * 3600
MAX_RELEASE_CODE = 128
HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
#: A command or machine id as the organisation names it (the helper checks the same).
ORDER_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_TIME = 2**40


def _refuse(message: str) -> ShieldApiError:
    return ShieldApiError(400, message)


def _reason(text: str) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) > MAX_REASON or not cleaned.isprintable():
        raise _refuse(f"the reason must be one line of at most {MAX_REASON} characters")
    return cleaned


def _resolve(host: str) -> list[str]:
    try:
        found = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    return sorted({str(ipaddress.ip_address(item[4][0].split("%")[0])) for item in found})


def reachable_addresses(keep: Iterable[str]) -> tuple[str, ...]:
    """*keep* as addresses and networks (host names resolved now); refuses anything invalid or a
    host that does not resolve — a freeze that would cut off the organisation's own server is
    never asked for silently."""
    out: list[str] = []
    for item in keep:
        text = str(item or "").strip()
        source = normalise_source(text)
        if source is None and HOST.match(text) and "." in text:
            resolved = _resolve(text)
            if not resolved:
                raise _refuse(f"{text} does not resolve: it can not be kept reachable")
            out.extend(resolved)
        elif source is None:
            raise _refuse(f"{text[:60]!r} is not an address, a network or a host name")
        else:
            out.append(source)
    unique = tuple(dict.fromkeys(out))
    if len(unique) > MAX_REACHABLE:
        raise _refuse(f"at most {MAX_REACHABLE} addresses may stay reachable")
    return unique


def freeze_state(now: Optional[float] = None) -> FreezeState:
    """The freeze as the helper last reported it, else as asked (a pending request reads frozen and
    not in effect), else :data:`NOT_FROZEN`. A helper report gone stale keeps a freeze it held,
    never in effect (nothing confirms it any longer)."""
    now = time.time() if now is None else now
    reported = report_part.freeze(now)
    if reported is not None and reported.frozen:
        return reported
    pending = requests.pending_freeze(now)
    if pending is not None and (reported is None or reported.freeze_id != pending.freeze_id):
        return pending
    return reported or NOT_FROZEN


#: Each network part in the person's words (:class:`FreezeParts`); a failure adds the helper's own reason.
_NETWORK_SAID = {
    "in_effect": "The network is closed, except for what must stay reachable.",
    "not_supported": "Blackbox can not close the network on this system yet, so the network stays open.",
    "waiting": "The system protection helper has not closed the network yet.",
    "unconfirmed": "The system protection helper is not reporting, so nothing confirms that the network is closed.",
    "failed": "The network is not closed.",
}


def freeze_parts(state: FreezeState, now: Optional[float] = None) -> FreezeParts:
    """What *state* does now, part by part: the agents' pause as the guard reads it, the network as the helper reports it."""
    now = time.time() if now is None else now
    paused = frozen_mark.frozen()
    if not state.frozen:
        return FreezeParts(agents_paused=paused, network="", detail="")
    kept = report_part.state(now)
    helper = kept.get("freeze") or {}
    holds = report_part.helper_holds(state.freeze_id, now)
    network = ("in_effect" if state.in_effect else "unconfirmed" if not (kept["fresh"] and helper)
               else "not_supported" if helper.get("supported") is False else "failed" if holds else "waiting")
    said = ["AI agents are paused." if paused else "AI agents are not paused.", _NETWORK_SAID[network]]
    if network == "failed" and helper.get("error"):
        said.append(f"The helper says: {helper['error']}.")
    waits = requests.plan_requests(now)
    if holds and (waits["unfreeze"] or {}).get("freeze_id") == state.freeze_id:
        said.append("Lifting it was asked: it stays frozen until the helper confirms.")
    if holds and waits["request"] is not None and waits["request"]["freeze_id"] != state.freeze_id:
        said.append("A new freeze waits behind this one and takes over when it ends"
                    + ("; the network can be open for some seconds in between." if state.in_effect else "."))
    return FreezeParts(agents_paused=paused, network=network, detail=" ".join(said))   # type: ignore[arg-type]


def _order(command_id: str, order_expires_at: int, order_signature: str, auto_release_seconds: int) -> dict[str, object]:
    if not command_id and not order_signature:
        return {"auto_release_seconds": auto_release_seconds}
    if not ORDER_ID.match(command_id) or type(order_expires_at) is not int or not 0 < order_expires_at < MAX_TIME \
            or not SIGNATURE.match(order_signature):
        raise _refuse("an organisation's order needs its command id, its expiry (unix seconds) and its signature (128 hex)")
    return {"command_id": command_id, "order_expires_at": order_expires_at, "order_signature": order_signature,
            "auto_release_seconds": auto_release_seconds}


def freeze(level: str, by: str, reason: str, *, auto_release_seconds: int = 0, release_code_hash: str = "",
           release_public_key: str = "", keep_reachable: Iterable[str] = (), organisation: str = "",
           command_id: str = "", order_expires_at: int = 0, order_signature: str = "") -> FreezeState:
    """Asks for a freeze (see the module doc); answers the state now — the current freeze when one
    is already held (a freeze is never replaced by another — except that the helper raises a held
    trusted one to an organisation's ordered full one), else the new one, not yet in effect. While a lift
    of the held one is on its way, the new one is stored behind it."""
    if level not in FREEZE_LEVELS or by not in FREEZE_BY:
        raise _refuse(f"level must be one of {', '.join(FREEZE_LEVELS)} and by one of {', '.join(FREEZE_BY)}")
    if type(auto_release_seconds) is not int or not 0 <= auto_release_seconds <= MAX_AUTO_RELEASE_SECONDS:
        raise _refuse(f"auto_release_seconds must be a whole number from 0 to {MAX_AUTO_RELEASE_SECONDS}")
    for name, value in (("release_code_hash", release_code_hash), ("release_public_key", release_public_key)):
        if value and not HEX64.match(value):
            raise _refuse(f"{name} must be 64 lower-case hex characters")
    if level == "full" and not (release_code_hash or release_public_key):
        raise _refuse("a full freeze needs a release key or a release code hash, or nothing could ever lift it")
    order = _order(command_id, order_expires_at, order_signature.lower(), auto_release_seconds)
    lifting = requests.lift_asked_for()   # read BEFORE the state: a report landing in between ends both
    current = freeze_state()
    behind = current.frozen and not (order.get("command_id") and current.level == "trusted" and level == "full")
    keep_lift = behind and current.level == "full" and level != "full"
    waiting = requests.pending_freeze()
    held = current.frozen and (waiting is None or waiting.freeze_id != current.freeze_id)   # by the helper: it ends that one
    # A full freeze takes the place of a trusted one waiting behind the held one, lift on its way or not: the helper
    # may have read a lift taken back since, and what follows must then be the full one.
    replaces = (held and waiting is not None and waiting.level == "trusted" and level == "full")
    if behind and not replaces and (lifting != current.freeze_id or waiting is not None):
        if lifting == current.freeze_id and not keep_lift:
            requests.drop_lift()
        # asked to freeze: the agents pause, whatever happened to an earlier pause
        frozen_mark.put(current, waiting=not held)
        return current
    now = time.time()
    state = FreezeState(frozen=True, freeze_id=secrets.token_hex(16), level=level, by=by, reason=_reason(reason),   # type: ignore[arg-type]
                        trigger="", since=now, auto_release_at=now + auto_release_seconds if auto_release_seconds else 0.0,
                        organisation=" ".join(str(organisation or "").split())[:80], in_effect=False)
    # WHY a new request behind a held freeze whose lift is on its way: the helper may have read that lift already, so
    # taking it back is not enough. It leaves a new request alone while it holds a freeze and takes it once that one ends.
    # A local freeze does not take back a full freeze's release: it was not the person's to give, nor to ask for again.
    requests.ask_freeze(state, release_code_hash, release_public_key, reachable_addresses(keep_reachable), order, keep_lift=keep_lift)
    shown = current if behind else state
    frozen_mark.put(shown, waiting=not held)
    return shown


def release_code_hash(code: str) -> str:
    """The hash a release code is checked by: SHA-256 hex of ``b"blackbox-release:"`` and the code
    with only ASCII letters and digits kept, upper-cased — so ``abcd-1234`` typed with spaces or
    dashes, in any case, is the same code. The root helper hashes exactly the same way."""
    kept = "".join(char for char in str(code or "") if char.isascii() and char.isalnum()).upper()
    return hashlib.sha256(RELEASE_CODE_PREFIX + kept.encode("ascii")).hexdigest()


def release_message(machine_id: str, freeze_id: str, command_id: str, expires_at: int) -> bytes:
    """The bytes a v2 release is signed over (the organisation's server and the helper use the same)."""
    return f"{RELEASE_PREFIX}{machine_id}:{freeze_id}:{command_id}:{expires_at}".encode("ascii")


def _verified_here(state: FreezeState, by: str, signature_hex: str, release_code: str, release: dict[str, object]) -> bool:
    """The release check when no helper holds the freeze (only then is it decided in Python)."""
    if state.level == "trusted":
        return True
    held = requests.release_material(state.freeze_id)
    if by == "code" and held.code_hash and release_code:
        return same_secret(release_code_hash(release_code), held.code_hash)   # a stored hash that is not ASCII: refused
    if by == "organisation" and held.public_key and signature_hex:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            if int(release["expires_at"]) <= time.time():   # type: ignore[call-overload]
                return False
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(held.public_key)).verify(bytes.fromhex(signature_hex), release_message(
                str(release["machine_id"]), state.freeze_id, str(release["command_id"]), int(release["expires_at"])))   # type: ignore[call-overload]
        except (InvalidSignature, ValueError):
            return False
        return True
    return False


def _could_lift(state: FreezeState, by: str, signature_hex: str, release_code: str, release: dict[str, object]) -> bool:
    """Whether this SAME release could also lift *state* — a freeze still only waiting for the helper, that one
    unfreeze should drop with the one it lifts (BB-412). A local unfreeze never lifts a full freeze; otherwise the
    release must verify against that freeze's own material, so a local unfreeze can not drop an organisation's full
    freeze."""
    if state.level == "full" and by == "local":
        return False
    return _verified_here(state, by, signature_hex, release_code, release)


def _release(by: str, command_id: str, expires_at: int, machine_id: str) -> dict[str, object]:
    if by != "organisation":
        return {}
    if not ORDER_ID.match(command_id) or not ORDER_ID.match(machine_id) or type(expires_at) is not int or not 0 < expires_at < MAX_TIME:
        raise _refuse("an organisation's release names its command id, this machine's id and its expiry (unix seconds)")
    return {"command_id": command_id, "expires_at": expires_at, "machine_id": machine_id}


def unfreeze(*, by: str, signature_hex: str = "", release_code: str = "", command_id: str = "", expires_at: int = 0,
             machine_id: str = "") -> FreezeState:
    """Asks to lift the freeze (see the module doc); answers the state now. *command_id*,
    *expires_at* and *machine_id*: what an organisation's v2 release is bound to (``by:
    organisation`` only). Raises 400 for a malformed request and 403 for one that can never lift
    this freeze."""
    if by not in UNFREEZE_BY or by == "timer":
        raise _refuse("by must be local, organisation or code (a timer is the helper's own)")
    signature_hex, release_code = str(signature_hex or "").strip().lower(), str(release_code or "")
    if signature_hex and not SIGNATURE.match(signature_hex):
        raise _refuse("signature_hex must be 128 hex characters (an ed25519 signature)")
    if len(release_code) > MAX_RELEASE_CODE:
        raise _refuse(f"a release code is at most {MAX_RELEASE_CODE} characters")
    release = _release(by, command_id, expires_at, machine_id)
    now = time.time()
    state = freeze_state(now)
    if not state.frozen:
        frozen_mark.remove_older()   # nothing is frozen: a pause an older version left would not end by itself
        return state
    if state.level == "full" and by == "local":
        raise ShieldApiError(403, "This freeze can only be lifted by your organisation or with its release code.")
    # One unfreeze also drops a DIFFERENT freeze still only waiting for the helper, so the Mac does not freeze again
    # the moment the helper returns (BB-412) — but only if this same release could lift that one too.
    waiting = requests.pending_freeze(now)
    if waiting is not None and waiting.freeze_id != state.freeze_id and _could_lift(waiting, by, signature_hex, release_code, release):
        requests.clear(waiting.freeze_id)
        # The helper may have read it already, to take it once the held one ends: then it is lifted when it shows up.
        requests.remember_lift(waiting.freeze_id, waiting.level, by, signature_hex, release_code, release)
    if report_part.helper_holds(state.freeze_id, now):
        requests.ask_unfreeze(state.freeze_id, by, signature_hex, release_code, release)
        return state
    if not _verified_here(state, by, signature_hex, release_code, release):
        requests.note_refused(state.freeze_id, by)
        raise ShieldApiError(403, "That release does not lift this freeze.")
    requests.clear(state.freeze_id)
    report_part.lifted_here(state.freeze_id)
    # Remember the lift: if the helper comes back still holding this freeze AT THIS LEVEL, send it the unfreeze again
    # (BB-412); an order that raised it to another level keeps the id but no longer takes a local lift.
    requests.remember_lift(state.freeze_id, state.level, by, signature_hex, release_code, release)
    # The agents' pause follows what still waits — never off while a freeze remains, so the page is never "frozen"
    # with the pause off (BB-412).
    frozen_mark.sync_waiting(requests.pending_freeze(now))
    return freeze_state(now)
