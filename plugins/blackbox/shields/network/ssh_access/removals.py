"""Removing a key from an account's ``authorized_keys`` — asked here, done by the root helper (it
alone may write another account's file). Blackbox never creates keys; the person may remove one
it shows.

A request names the account and the key's fingerprint; it is carried in the plan's
``ssh_access.remove`` for :data:`REQUEST_SECONDS` (the helper acts on each id once and lists it in
its report's ``answered``). The helper rewrites only that account's file, keeping every other
line, its owner and its mode.

Usage::

    ask("ops", "SHA256:…")
    plan_removals(now)        # [{"request_id", "user", "fingerprint"}]
"""

from __future__ import annotations

import secrets
import threading
import time
from typing import Any, Optional

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from ...shield_api import ShieldApiError
from .keys import USER, normalise_fingerprint

REQUEST_SECONDS = 120
MAX_PENDING = 20
_lock = threading.Lock()


def _path() -> Any:
    return constants.blackbox_home() / "network-shield" / "ssh-removals.json"


def _fresh(now: float) -> list[dict[str, Any]]:
    held = read_json_object(_path()) or {}
    return [item for item in held.get("remove", []) if isinstance(item, dict) and now - float(item.get("at") or 0) < REQUEST_SECONDS]


def ask(user: Any, fingerprint: Any) -> str:
    """Queues removing *fingerprint* from *user*'s file; answers the request id. 400 when invalid."""
    name, key = str(user or ""), normalise_fingerprint(fingerprint)
    if not USER.match(name) or key is None:
        raise ShieldApiError(400, "name the account and the key's SHA256 fingerprint")
    now = time.time()
    request_id = secrets.token_hex(8)
    with _lock:
        pending = [item for item in _fresh(now) if (item["user"], item["fingerprint"]) != (name, key)][-(MAX_PENDING - 1):]
        pending.append({"request_id": request_id, "user": name, "fingerprint": key, "at": now})
        write_json_object(_path(), {"remove": pending}, what="SSH access's key removals")
    return request_id


def answered(request_ids: list[str]) -> None:
    """Drops the requests the helper acted on."""
    if not request_ids:
        return
    with _lock:
        pending = [item for item in _fresh(time.time()) if item["request_id"] not in request_ids]
        write_json_object(_path(), {"remove": pending}, what="SSH access's key removals")


def plan_removals(now: Optional[float] = None) -> list[dict[str, str]]:
    """The removals the plan carries."""
    return [{key: item[key] for key in ("request_id", "user", "fingerprint")} for item in _fresh(time.time() if now is None else now)]
