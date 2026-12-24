"""One change held for the person, and what the paired companion app signs about it (moved out of :mod:`.store`).

:class:`Held` is the change as the store keeps it (its route, the exact body's digest and what it means); the
functions are the texts both sides agree on: the proof the app sends (:func:`sign` over :func:`answer_message` or
:func:`pair_message`), the key's fingerprint the person compares, and a change's kind and meaning.

Usage::

    held = Held(request_id, route, body_digest(body), tuple(reasons), created, kind=kind_of(reasons))
    proof = sign(key, answer_message("approve", held))
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional, Sequence

from ..kernel.canonical_json import canonical_json

#: The companion app's key length, in bytes.
KEY_BYTES = 32
#: Hex digits of a key's fingerprint the person compares (64 bits: no key can be ground to match).
FINGERPRINT_HEX = 16


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign(key: bytes, message: str) -> str:
    """The proof the companion app sends: HMAC-SHA256 of *message* with its key, as hex."""
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


class PrivacyReason(str):
    """A reason that is a privacy choice (keeping prompt text, sharing reports), not a loosening of
    protection — so a companion app can word its dialog as one without matching the text (FIX-0607, KI-550).
    A plain ``str`` everywhere else."""


def meaning_of(reasons: Sequence[str], saved: object = None) -> str:
    """The digest of what a change means as judged now: every reason with ALL its values (``display_safety.Worded``), and *saved*,
    what the settings writer would store (paths resolved). Compared after the person's yes; only the
    digest is kept, because *saved* may hold a secret."""
    whole = [getattr(reason, "whole", str(reason)) for reason in reasons]
    return hashlib.sha256(canonical_json([whole, saved]).encode("utf-8")).hexdigest()


#: What a held change is: a loosening of protection, or a privacy choice the person makes.
PROTECTION, PRIVACY = "protection", "privacy"


def kind_of(reasons: tuple[str, ...] | list[str]) -> str:
    """:data:`PRIVACY` when every one of *reasons* is a :class:`PrivacyReason`, else
    :data:`PROTECTION` (a mixed change is worded the stricter way)."""
    return PRIVACY if reasons and all(isinstance(reason, PrivacyReason) for reason in reasons) else PROTECTION


def privacy(judge):
    """*judge* (a section judge) with every reason it gives marked a :class:`PrivacyReason`."""
    def judged(value):
        return [PrivacyReason(reason) for reason in judge(value)]
    return judged


@dataclass
class Held:
    """One change waiting for the person: what it is (``reasons``, shown in the dialog) and the
    exact request it was (route + body digest), so only THAT change can be applied with it."""

    id: str
    route: str
    body_sha256: str
    reasons: tuple[str, ...]
    created: float
    approved_at: Optional[float] = None
    #: :data:`PROTECTION` or :data:`PRIVACY` (:func:`kind_of` its reasons when it was held).
    kind: str = PROTECTION
    #: :func:`meaning_of` the change when it was held ("" when the caller compares route and body only).
    meaning: str = ""

    def as_json(self) -> dict[str, object]:
        return {"id": self.id, "route": self.route, "body_sha256": self.body_sha256, "kind": self.kind,
                "reasons": [str(reason) for reason in self.reasons], "created": self.created,
                "approved": self.approved_at is not None}


def answer_message(verb: str, held: Held) -> str:
    """What the app signs to answer *held*: ``<approve|deny>:<id>:<route>:<body sha256>``."""
    return f"{verb}:{held.id}:{held.route}:{held.body_sha256}"


def pair_message(new_key_hex: str) -> str:
    return f"pair:{new_key_hex}"


def fingerprint(key: bytes) -> str:
    """A key's short fingerprint as the person reads it (``ab12-cd34-ef56-7890``): the first
    :data:`FINGERPRINT_HEX` hex digits of its SHA-256. The companion app shows the same one, so the
    person confirms the pairing of THEIR app's key."""
    digits = hashlib.sha256(key).hexdigest()[:FINGERPRINT_HEX]
    return "-".join(digits[index:index + 4] for index in range(0, FINGERPRINT_HEX, 4))


def decoded_key(key_hex: str) -> Optional[bytes]:
    """*key_hex* decoded, or None when it is not a :data:`KEY_BYTES`-byte key in hex."""
    try:
        key = bytes.fromhex(key_hex)
    except (TypeError, ValueError):
        return None
    return key if len(key) == KEY_BYTES else None


__all__ = ["FINGERPRINT_HEX", "KEY_BYTES", "PRIVACY", "PROTECTION", "Held", "PrivacyReason", "answer_message", "body_digest", "decoded_key", "fingerprint", "kind_of", "meaning_of", "pair_message", "privacy", "sign"]
