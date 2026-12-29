"""What an installed add-on serves on a shield, on v1: its opt-in, typed additions (DEC-346, reviewed: BE1-BE4).

The engine names no addition. An add-on registers them (``shields.V1Addition``) and these three entries serve any of
them, for the v1 rows ``shields.additions`` / ``shields.addition`` / ``shields.change_addition``. Every one is the
owner's (the route table refuses an agent before any add-on code runs); the read-only view reads an addition only
through the add-on's own reduction, after which every text that looks like a place is emptied (BE2:
``viewer.old_answer``). Bounds (BE4): each query value at most :data:`MAX_PARAM_CHARS`; the answer at most
:data:`MAX_ANSWER_BYTES` as JSON; the handler at most :data:`HANDLER_SECONDS` (long work goes through a job). A
handler that raises, answers something other than its record, too much or too late is :class:`Unavailable` (503
``addon_unavailable``): the add-on fails, the engine does not.

A write goes through the approvals gate on the old route's path (``/api/shields/<id>/api/<name>``), so the judge
that holds it is the ONE judge of that write (BE1): the old route's own, or the v1-only addition's, which joined
the shield's judges (``shields.write_weakening``: a judge that raises holds the change).

Usage (the dashboard's v1 handlers, with the dashboard's ``ShieldContext``)::

    listing("file-shield", viewer=False)                                   # (ShieldAdditionInfo, ...)
    read("file-shield", "downloads", {"folder": "Documents"}, context, viewer=False)   # ShieldAddition
    change("network-shield", "history-clear", {"count": 4}, context)       # changes.Outcome (value: ShieldAddition)
"""

from __future__ import annotations

import contextvars
import dataclasses
import json
import threading
from typing import Any, Mapping

from .. import models, viewer as view
from ..changes import Outcome, through_approvals

#: The longest query value an addition is handed.
MAX_PARAM_CHARS = 1024
#: The largest answer an addition may give, as JSON (about 1 MiB).
MAX_ANSWER_BYTES = 1024 * 1024
#: How long the engine waits for an addition's handler. WHY a limit: a v1 call is answered while the caller waits;
#: work that takes longer is a job the add-on starts and the caller follows.
HANDLER_SECONDS = 10.0


class NotServed(LookupError):
    """No such addition for this caller (404)."""


class BadParam(ValueError):
    """A query the addition does not take (400), naming the parameter."""

    def __init__(self, param: str, words: str) -> None:
        super().__init__(words)
        self.param = param


class Unavailable(RuntimeError):
    """The add-on did not answer as its addition promised (503 ``addon_unavailable``)."""


def _served(shield_id: str) -> list[tuple[str, Any]]:
    from ... import shields
    return shields.v1_additions(shield_id)


def _find(shield_id: str, name: str, method: str, viewer: bool) -> tuple[str, Any]:
    for provider, addition in _served(shield_id):
        if addition.name == name and addition.method == method and (not viewer or addition.viewer is not None):
            return provider, addition
    raise NotServed(f"no addition {name!r} on {shield_id!r}")


def _judged(shield_id: str, name: str) -> bool:
    """Whether write *name* has a judge, read from the shield's judges: never by calling one (it may read state)."""
    from ... import shields
    shield = shields.get(shield_id)
    return shield is not None and shield.api is not None and name in shield.api.weakening


def listing(shield_id: str, *, viewer: bool) -> tuple[models.ShieldAdditionInfo, ...]:
    """The additions of *shield_id*, each with its record's JSON Schema; the read-only view's names only the reads with
    a viewer reduction (BE2)."""
    return tuple(models.ShieldAdditionInfo(
        name=addition.name, method=addition.method, provider=provider, params=tuple(addition.params),
        schema=models.json_schema(addition.record, inline=True),
        judged=addition.method == "POST" and _judged(shield_id, addition.name))
        for provider, addition in _served(shield_id) if not viewer or addition.viewer is not None)


def _in_time(addition: Any, context: Any, data: Mapping[str, Any]) -> Any:
    """The handler's answer within :data:`HANDLER_SECONDS`. WHY a daemon thread, never an executor: a handler that never
    returns must not hold the process's exit (LES-PENDING-e2d16b); it is left to finish on its own."""
    done, answer = threading.Event(), {}

    def run() -> None:
        try:
            answer["value"] = addition.handler(context, data)
        except Exception as failed:   # health: allow BLE001 -- the add-on's failure is answered, never raised here
            answer["error"] = failed
        finally:
            done.set()

    scope = contextvars.copy_context()   # the caller's profile scope goes with the handler
    threading.Thread(target=scope.run, args=(run,), name=f"blackbox-addition-{addition.name}",   # health: allow HX012 -- carries the caller's contextvars itself (copy_context, as spawn_context_thread does); the engine imports nothing of Hermes' agent package
                     daemon=True).start()
    if not done.wait(HANDLER_SECONDS):
        # WHY a write says more (review BF1): the handler goes on after the engine stops waiting, so the change may
        # still be made; the caller reads the state before it sends the change again.
        still = "; it goes on, so the change may still be applied: read the state before sending it again" \
            if addition.method == "POST" else ""
        raise Unavailable(f"the add-on did not answer {addition.name!r} in {HANDLER_SECONDS:g} s{still}")
    if "error" in answer:
        from ... import shields
        if isinstance(answer["error"], shields.ShieldApiError):
            raise answer["error"]   # the add-on's own refusal, said on purpose: its status and words are kept
        raise Unavailable(f"the add-on failed on {addition.name!r}") from answer["error"]
    return answer.get("value")


def _data(addition: Any, value: Any, viewer: bool) -> dict[str, Any]:
    if not isinstance(value, addition.record):
        raise Unavailable(f"the add-on answered {addition.name!r} with something other than its record")
    if viewer:
        value = addition.viewer(value)
        if not isinstance(value, addition.record):
            raise Unavailable(f"the add-on's reduction of {addition.name!r} is not its record")
    data = dataclasses.asdict(value)
    if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > MAX_ANSWER_BYTES:
        raise Unavailable(f"the add-on's answer to {addition.name!r} is larger than {MAX_ANSWER_BYTES} bytes")
    return view.old_answer(data) if viewer else data   # BE2: the core's own scrub after the add-on's reduction


def read(shield_id: str, name: str, query: Mapping[str, str], context: Any, *, viewer: bool) -> models.ShieldAddition:
    """Addition *name* of *shield_id* read with *query* (:class:`NotServed`, :class:`BadParam`, :class:`Unavailable`)."""
    provider, addition = _find(shield_id, name, "GET", viewer)
    for param, value in query.items():
        if param not in addition.params:
            raise BadParam(param, f"{name} takes no query {param!r}" + (
                f" (it takes {', '.join(addition.params)})" if addition.params else ""))
        if len(value) > MAX_PARAM_CHARS:
            raise BadParam(param, f"{param} is longer than {MAX_PARAM_CHARS} characters")
    value = _in_time(addition, context, dict(query))
    return models.ShieldAddition(shield=shield_id, name=name, provider=provider, data=_data(addition, value, viewer))


def change(shield_id: str, name: str, body: Mapping[str, Any], context: Any) -> Outcome:
    """Addition *name* of *shield_id* applied with *body*, once the approvals gate lets it (held: 428)."""
    provider, addition = _find(shield_id, name, "POST", viewer=False)

    def apply() -> models.ShieldAddition:
        value = _in_time(addition, context, dict(body))
        return models.ShieldAddition(shield=shield_id, name=name, provider=provider, data=_data(addition, value, False))

    from ... import approvals
    return through_approvals(approvals.shield_route(shield_id, name), dict(body), apply)


__all__ = ["HANDLER_SECONDS", "MAX_ANSWER_BYTES", "MAX_PARAM_CHARS", "BadParam", "NotServed", "Unavailable",
           "change", "listing", "read"]
