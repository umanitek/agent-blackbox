"""The root helper's collection, checked item by item before anything is kept (helper/PLAN.md
"Incident collection"). One bad item refuses the whole post: a confused or hostile writer is
noticed, never half-believed. Each section has a table of the fields its items may hold and what
each must be (Table-driven validation: one small checker per kind of value).

Usage::

    post = validate_post(body)      # raises ShieldApiError(400) with why
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Mapping

from ...shield_api import ShieldApiError

#: The sections the helper collects (the ``report`` inspection's), in its order.
HELPER_SECTIONS = ("machine", "processes", "connections", "listening", "logins", "ssh", "persistence", "recent_files", "findings")
MAX_ITEMS_PER_POST = 5000
MAX_PARTS = 64
REQUEST_ID = re.compile(r"^[0-9a-f]{16}$")
_HEX64 = re.compile(r"^([0-9a-f]{64})?$")
_FINGERPRINT = re.compile(r"^(SHA256:[A-Za-z0-9+/]{43})?$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
Check = Callable[[Any], bool]


def _refuse(message: str) -> ShieldApiError:
    return ShieldApiError(400, f"incident collection: {message}")


def _text(most: int) -> Check:
    return lambda value: isinstance(value, str) and len(value) <= most and not _CONTROL.search(value)


def _whole(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 2**63


def _maybe_whole(value: Any) -> bool:
    return value is None or _whole(value)


def _flag(value: Any) -> bool:
    return isinstance(value, bool)


def _ip(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _ip_or_empty(value: Any) -> bool:
    return value == "" or _ip(value)


def _pattern(compiled: re.Pattern[str]) -> Check:
    return lambda value: isinstance(value, str) and bool(compiled.match(value))


def _one_of(*allowed: str) -> Check:
    return lambda value: value in allowed


PATH, NAME, NOTE = _text(1024), _text(64), _text(300)
_FILE = {"path": PATH, "size": _whole, "mtime": _whole, "mode": _text(8), "uid": _whole, "sha256": _pattern(_HEX64), "hash_note": NOTE}
_SOCKET = {"protocol": _one_of("tcp4", "tcp6", "udp4", "udp6"), "local_ip": _ip, "local_port": _whole, "remote_ip": _ip,
           "remote_port": _whole, "state": _text(16), "pid": _whole, "process": NAME, "user": NAME}
#: Every field each section's items may hold.
FIELDS: dict[str, dict[str, Check]] = {
    "machine": {"os": _text(128), "kernel": _text(600), "architecture": NAME, "hostname": _text(256), "uptime_seconds": _whole,
                "boot_time": _whole},
    "processes": {"pid": _whole, "ppid": _whole, "uid": _maybe_whole, "user": NAME, "name": NAME, "state": _text(4), "exe": PATH,
                  "exe_deleted": _flag, "sha256": _pattern(_HEX64), "hash_note": NOTE, "started": _whole, "cmdline_length": _whole},
    "connections": _SOCKET,
    "listening": _SOCKET,
    "logins": {"kind": _one_of("current", "recent", "failed"), "user": NAME, "line": NAME, "host": _text(256), "at": _whole,
               "pid": lambda v: type(v) is int, "source": _text(256), "count": _whole, "last_at": _whole, "accounts": _whole},
    "ssh": {"kind": _one_of("key", "session", "file"), "user": NAME, "file": PATH, "fingerprint": _pattern(_FINGERPRINT),
            "key_type": NAME, "comment": _text(120), "cert_authority": _flag, "pid": _whole, "remote_ip": _ip_or_empty,
            "method": NAME, "ca_fingerprint": _pattern(_FINGERPRINT), "started": _whole, **_FILE},
    "persistence": {"kind": NAME, "path": PATH, "label": _text(128), "program": PATH, "sha256": _pattern(_HEX64), "size": _whole,
                    "mtime": _whole, "changed_in_window": _flag},
    "recent_files": {**_FILE, "place": NAME},
    "findings": {"kind": _one_of("log", "finding"), "log": PATH, "size": _whole, "mtime": _whole, "sha256": _pattern(_HEX64),
                 "ts": _whole, "event": NAME, "framework": NAME, "confirmed": _flag, "identifier": _text(128), "category": _text(128),
                 "severity": _text(128), "source": _text(128), "tool_name": _text(128), "found_in": _text(128)},
}


def _item(section: str, raw: Any) -> dict[str, Any]:
    allowed = FIELDS[section]
    if not isinstance(raw, dict):
        raise _refuse(f"each {section} item is an object")
    for key, value in raw.items():
        check = allowed.get(key)
        if check is None or not check(value):
            raise _refuse(f"{section}.{str(key)[:40]} is not in the expected form")
    return dict(raw)


def _base(body: Mapping[str, Any]) -> dict[str, Any]:
    if not REQUEST_ID.match(str(body.get("request_id") or "")):
        raise _refuse("request_id is 16 lower-case hex")
    hours, taken_at = body.get("hours"), body.get("taken_at")
    if type(hours) is not int or not 1 <= hours <= 720 or not _whole(taken_at):
        raise _refuse("hours (1..720) and taken_at (unix seconds) are whole numbers")
    return {"request_id": body["request_id"], "hours": hours, "taken_at": float(taken_at)}


def validate_post(body: Mapping[str, Any]) -> dict[str, Any]:
    """One checked post: either ``{request_id, hours, taken_at, supported: False, error}`` or one
    part of a section ``{request_id, hours, taken_at, section, part, parts, complete, reason,
    truncated, items}``."""
    post = _base(body)
    if body.get("supported") is False:
        error = body.get("error")
        if not _text(300)(error):
            raise _refuse("error is a short text")
        return {**post, "supported": False, "error": error}
    section, part, parts = body.get("section"), body.get("part"), body.get("parts")
    if section not in HELPER_SECTIONS:
        raise _refuse(f"section is one of {', '.join(HELPER_SECTIONS)}")
    if type(parts) is not int or not 1 <= parts <= MAX_PARTS or type(part) is not int or not 0 <= part < parts:
        raise _refuse(f"part and parts number at most {MAX_PARTS} parts")
    items = body.get("items")
    if not isinstance(items, list) or len(items) > MAX_ITEMS_PER_POST:
        raise _refuse(f"items is a list of at most {MAX_ITEMS_PER_POST}")
    if not _flag(body.get("complete")) or not _flag(body.get("truncated")) or not _text(300)(body.get("reason")):
        raise _refuse("complete and truncated are true or false, reason a short text")
    return {**post, "supported": True, "section": section, "part": part, "parts": parts, "complete": body["complete"],
            "truncated": body["truncated"], "reason": body["reason"], "items": [_item(section, item) for item in items]}
