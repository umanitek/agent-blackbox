"""Public keys and approved entries, read strictly: a fingerprint is worked out from the key
itself, never trusted from a label, and every field of an entry is checked before it counts.

Fingerprints are OpenSSH's own: ``SHA256:`` and the base64 (no padding) of the SHA-256 of the
key's wire bytes — what ``ssh-keygen -lf`` prints and what sshd logs on a login.

Usage::

    fingerprint_of("ssh-ed25519 AAAAC3Nz…")   # "SHA256:…", None when it is no public key
    read_entry(raw, origin="local")            # ApprovedEntry, None when anything is invalid
    entry_json(entry)                          # the stored / planned shape
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from typing import Any, Mapping, Optional

from ..mode import normalise_source
from .model import ApprovedEntry

#: Key types an entry may name (the OpenSSH user-key types still in use; DSA is gone).
KEY_TYPES = frozenset({
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
})
FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
#: A POSIX account name (what sshd's ``%u`` can be).
#: The account an organisation's investigators log in as (read-only, the collector forced); only an
#: organisation's certificate authority may name it (helper ``ssh_access::control``).
INSPECT_USER = "blackbox-inspect"
USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
MAX_USERS = 50
MAX_SOURCES = 50
MAX_LABEL = 80
MAX_KEY_TEXT = 16384
#: The latest expiry an entry may hold (2100-01-01).
MAX_EXPIRES = 4_102_444_800
ORIGINS = ("local", "organisation")
KINDS = ("key", "authority")


def _wire_type(blob: bytes) -> Optional[str]:
    """The key type written inside *blob* (its first length-prefixed string)."""
    if len(blob) < 4:
        return None
    (size,) = struct.unpack(">I", blob[:4])
    if size > 64 or len(blob) < 4 + size:
        return None
    try:
        return blob[4:4 + size].decode("ascii")
    except UnicodeDecodeError:
        return None


def parse_public_key(text: Any) -> Optional[tuple[str, bytes]]:
    """``(type, wire bytes)`` of ``<type> <base64> [comment]``; None for anything else (a type
    that does not match the bytes, bad base64, an unknown type, a line too long)."""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_KEY_TEXT:
        return None
    parts = text.split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(blob).decode("ascii") != parts[1]:
        return None   # non-canonical (stray trailing bits): the helper's decoder refuses it (review round 3, E5)
    return (parts[0], blob) if _wire_type(blob) == parts[0] else None


def fingerprint_of_blob(blob: bytes) -> str:
    """OpenSSH's SHA256 fingerprint of a key's wire bytes."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def fingerprint_of(text: Any) -> Optional[str]:
    """The SHA256 fingerprint of a public key line; None when it is not one."""
    parsed = parse_public_key(text)
    return fingerprint_of_blob(parsed[1]) if parsed else None


def key_without_comment(text: str) -> str:
    """``<type> <base64>`` of a public key line (the comment and spacing dropped)."""
    return " ".join(text.split()[:2])


def normalise_fingerprint(value: Any) -> Optional[str]:
    """*value* as ``SHA256:…``; None when it is not one."""
    text = str(value or "").strip()
    return text if FINGERPRINT.match(text) else None


def _names(raw: Any, pattern: re.Pattern[str], limit: int) -> Optional[tuple[str, ...]]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)) or len(raw) > limit:
        return None
    names = tuple(dict.fromkeys(str(item) for item in raw))
    return names if all(isinstance(item, str) and pattern.match(item) for item in raw) else None


def _sources(raw: Any) -> Optional[tuple[str, ...]]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)) or len(raw) > MAX_SOURCES:
        return None
    sources = [normalise_source(item) for item in raw]
    return None if any(source is None for source in sources) else tuple(dict.fromkeys(sources))   # type: ignore[arg-type]


def _label(raw: Any) -> Optional[str]:
    text = " ".join(str(raw or "").split())
    return text if len(text) <= MAX_LABEL and text.isprintable() else None


def _key_part(raw: Mapping[str, Any], kind: str) -> Optional[tuple[str, str]]:
    """``(fingerprint, public key)`` of an entry: the key, when given, must have that fingerprint;
    an authority must give its key (sshd needs it to check certificates)."""
    fingerprint = normalise_fingerprint(raw.get("fingerprint"))
    public_key = str(raw.get("public_key") or "").strip()
    if public_key:
        computed = fingerprint_of(public_key)
        if computed is None or (fingerprint is not None and fingerprint != computed):
            return None
        return computed, key_without_comment(public_key)
    if kind == "authority" or fingerprint is None:
        return None
    return fingerprint, ""


def read_entry(raw: Any, origin: str = "local") -> Optional[ApprovedEntry]:
    """An approved entry from its stored / supplied form, checked field by field; None when any
    field is invalid (the caller names it: one bad entry drops alone, LES-PENDING-72c44c)."""
    if not isinstance(raw, Mapping) or origin not in ORIGINS:
        return None
    kind = raw.get("kind", "key")
    expires = raw.get("expires_at", 0)
    if kind not in KINDS or type(expires) is not int or not 0 <= expires <= MAX_EXPIRES:
        return None
    key = _key_part(raw, kind)
    users, sources, label = _names(raw.get("users"), USER, MAX_USERS), _sources(raw.get("sources")), _label(raw.get("label"))
    if key is None or users is None or sources is None or label is None:
        return None
    if origin != "organisation" and INSPECT_USER in users:
        return None   # only an organisation turns inspections on (the helper holds the same rule)
    return ApprovedEntry(fingerprint=key[0], kind=kind, public_key=key[1], users=users, sources=sources,
                         label=label, origin=origin, expires_at=expires)   # type: ignore[arg-type]


def entry_json(entry: ApprovedEntry) -> dict[str, Any]:
    """The stored / planned shape of *entry* (what :func:`read_entry` reads back)."""
    return {"fingerprint": entry.fingerprint, "kind": entry.kind, "public_key": entry.public_key,
            "users": list(entry.users), "sources": list(entry.sources), "label": entry.label,
            "origin": entry.origin, "expires_at": entry.expires_at}
