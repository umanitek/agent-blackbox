"""The root helper's share of an incident report: asked through the plan, posted back in parts.

The engine never reads root-only places as the person (every process's program, the failed
logins, root's files): it asks the helper, which runs the same collectors as ``blackbox-inspect``
and answers in parts (``POST …/incident-collection``, signed like every helper report).

* :func:`ask` records a request (``network-shield/incident-request.json``); :func:`plan_part`
  carries it in the helper's plan (``"incident": {"request": {"request_id", "hours"}}``, laid over
  the cached plan by ``protect.enforcement.plan``; no ``incident`` key while none is asked) for
  :data:`REQUEST_SECONDS`.
* :func:`receive` keeps each checked part (:mod:`.validate`) in ``network-shield/incident-collection.json``
  (mode 0600, one collection: the newest request's) and wakes :func:`wait` once every section's
  every part is in.

Usage::

    request_id = ask(24)
    held = wait(request_id, timeout=20.0)     # Collection, or None (not answered in time)
    plan_part()                                # {"incident": {"request": {...} | None}}
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from ...shield_api import ShieldApiError
from .validate import HELPER_SECTIONS

#: How long a request is carried in the plan (the helper reads the plan every 3–15 s).
REQUEST_SECONDS = 600
#: The most item bytes one collection keeps (the whole report's bound).
MAX_COLLECTION_BYTES = 2 * 1024 * 1024
#: The file's mode: the person's own (it names processes, paths and addresses on this machine).
PRIVATE = 0o600
_arrived = threading.Condition()


@dataclass(frozen=True)
class HelperSection:
    """One section as the helper read it."""

    complete: bool
    reason: str
    truncated: bool
    items: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class Collection:
    """A finished collection: what the helper read for *request_id* at *taken_at*, or why it could
    not (*supported* False with *error*)."""

    request_id: str
    hours: int
    taken_at: float
    supported: bool
    error: str
    sections: Mapping[str, HelperSection]


def _folder() -> Any:
    return constants.blackbox_home() / "network-shield"


def _request_path() -> Any:
    return _folder() / "incident-request.json"


def _store_path() -> Any:
    return _folder() / "incident-collection.json"


def ask(hours: int, now: Optional[float] = None) -> str:
    """Records a collection request for the last *hours*; answers its id."""
    request_id = secrets.token_hex(8)
    write_json_object(_request_path(), {"request_id": request_id, "hours": hours, "at": time.time() if now is None else now},
                      what="the incident collection request", mode=PRIVATE)
    return request_id


def plan_part(now: Optional[float] = None) -> dict[str, Any]:
    """``{"incident": {"request": {"request_id", "hours"} | None}}`` for the helper's plan."""
    now = time.time() if now is None else now
    held = read_json_object(_request_path()) or {}
    fresh = isinstance(held.get("request_id"), str) and now - float(held.get("at") or 0) < REQUEST_SECONDS
    return {"incident": {"request": {"request_id": held["request_id"], "hours": int(held.get("hours") or 24)} if fresh else None}}


def plan_key(now: Optional[float] = None) -> str:
    """What the plan part is now, as text (a change rebuilds the plan)."""
    return json.dumps(plan_part(now), sort_keys=True)


def _finished(store: Mapping[str, Any]) -> bool:
    if store.get("supported") is False:
        return True
    sections = store.get("sections") or {}
    return all(name in sections and len(sections[name]["chunks"]) == sections[name]["parts"] for name in HELPER_SECTIONS)


def receive(post: Mapping[str, Any], now: Optional[float] = None) -> dict[str, Any]:
    """Keeps one checked part (a part of an older request than the one kept is refused)."""
    now = time.time() if now is None else now
    with _arrived:
        store = read_json_object(_store_path()) or {}
        if store.get("request_id") != post["request_id"]:
            store = {"request_id": post["request_id"], "hours": post["hours"], "taken_at": post["taken_at"], "supported": True,
                     "error": "", "sections": {}, "bytes": 0}
        if post["supported"] is False:
            store.update(supported=False, error=post["error"])
        else:
            size = len(json.dumps(post["items"]))
            if store["bytes"] + size > MAX_COLLECTION_BYTES:
                raise ShieldApiError(413, "incident collection: over its size bound")
            section = store["sections"].setdefault(post["section"], {"parts": post["parts"], "chunks": {}})
            section.update(parts=post["parts"], complete=post["complete"], reason=post["reason"], truncated=post["truncated"])
            section["chunks"][str(post["part"])] = post["items"]
            store["bytes"] += size
        store["received_at"] = now
        store["finished"] = _finished(store)
        write_json_object(_store_path(), store, what="the incident collection", mode=PRIVATE)
        if store["finished"]:
            _arrived.notify_all()
    return {"kept": True, "finished": store["finished"]}


def _collection(store: Mapping[str, Any]) -> Collection:
    sections = {}
    for name, held in (store.get("sections") or {}).items():
        items = [item for index in range(int(held["parts"])) for item in held["chunks"].get(str(index), [])]
        sections[name] = HelperSection(complete=bool(held.get("complete")), reason=str(held.get("reason") or ""),
                                       truncated=bool(held.get("truncated")), items=tuple(items))
    return Collection(request_id=store["request_id"], hours=int(store["hours"]), taken_at=float(store["taken_at"]),
                      supported=store.get("supported") is not False, error=str(store.get("error") or ""), sections=sections)


def finished(request_id: Optional[str] = None) -> Optional[Collection]:
    """The kept collection when it is finished (and is *request_id*'s, when given)."""
    store = read_json_object(_store_path()) or {}
    if not store.get("finished") or (request_id is not None and store.get("request_id") != request_id):
        return None
    return _collection(store)


def latest(hours: int, fresh_seconds: float, now: Optional[float] = None) -> Optional[Collection]:
    """The kept collection for the same *hours* read within *fresh_seconds*, or None."""
    now = time.time() if now is None else now
    held = finished()
    return held if held and held.hours == hours and now - held.taken_at <= fresh_seconds else None


def wait(request_id: str, timeout: float) -> Optional[Collection]:
    """The collection for *request_id* once finished, waiting at most *timeout* seconds."""
    deadline = time.monotonic() + timeout
    with _arrived:
        while True:
            held = finished(request_id)
            left = deadline - time.monotonic()
            if held is not None or left <= 0:
                return held
            _arrived.wait(min(left, 1.0))   # WHY a 1 s cap: another process (a CLI) may finish it on disk
