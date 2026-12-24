"""The person's switch for conversation text read through v1 (DEC-290, design §16.2): who may READ the conversation
text Blackbox already keeps — never what is kept (each kind's own recording switch decides that).

Usage::

    serving()                      # "off" | "this-dashboard" | "on": the ONE gate every conversation read asks
    validate({"serve": "on"}, errors)   # the settings writer's validator (kernel.settings.SECTION_VALIDATORS)
    weakening({"serve": "on"})     # the approvals judge's reasons, in the privacy review's words (approvals.SECTION_JUDGES)

Two saved sections, split by what the person confirms (LES-228: no clock value inside what is approved):

* ``conversation_text`` — ``{"serve", "replaced"}``: what the person asked for, and what ``on`` falls back to. Only
  ``serve`` comes from the caller. The approvals judge reads this one, so the same change digests the same, and an
  approval given for it matches it when it is sent again.
* ``conversation_text_stamp`` — ``{"on_until", "history"}``: stamped by :func:`stamp` right after an approved change
  applied (the engine's settings update), never by a caller — its validator accepts a write only inside
  :func:`stamp`. A ``serve`` written by any other path has no stamp, so :func:`serving` reads ``off``: the switch is
  set through the engine (v1's ``settings.update``).

* ``on`` lasts 24 hours (DEC-299): ``on_until`` is stamped at the write, and :func:`serving` answers "on" only while
  ``0 < on_until - now <= 24 h`` — the upper bound too, so an edited date or a clock set back can not stretch it
  (privacy review R2). Otherwise it falls back to the value ``on`` replaced when that is a readable ``this-dashboard``, and to
  ``off`` in every other case (expired, missing, unreadable, out of bounds): the one value that proves "on" is tested,
  never "not off" (LES-159). ``this-dashboard`` does not expire.
* every change of ``serve`` is kept in ``history`` (when, from, to; the last :data:`MAX_HISTORY`): the consent
  record — turning it off is as easy as turning it on, and applies at once.
"""

from __future__ import annotations

import contextvars
import time
from typing import Any, Mapping, Optional

from ...approvals import PrivacyReason
from ...kernel import config

SECTION, STAMP_SECTION = "conversation_text", "conversation_text_stamp"
#: Set only inside :func:`stamp`: the stamp section's validator refuses every other write.
_STAMPING: contextvars.ContextVar[bool] = contextvars.ContextVar("conversation_text_stamping", default=False)
OFF, THIS_DASHBOARD, ON = "off", "this-dashboard", "on"
SERVE = (OFF, THIS_DASHBOARD, ON)
#: How long ``on`` lasts (DEC-299).
ON_FOR_SECONDS = 24 * 60 * 60
#: The consent record's length: the newest changes of the switch.
MAX_HISTORY = 20
_RANK = {OFF: 0, THIS_DASHBOARD: 1, ON: 2}
#: What the person is asked before a step up, in the privacy review's words (R1): everything the switch opens.
WORDS = {
    ON: "Let any program that holds Blackbox's owner key read, for 24 hours: the conversation around a finding or a "
        "wallet event (your messages, the agent's replies and tool output), and any prompts you chose to keep. Known "
        "secrets are removed. Such a program could send it elsewhere.",
    THIS_DASHBOARD: "Let Blackbox's own dashboard page show the conversation around a finding or a wallet event (your "
                    "messages, the agent's replies and tool output), and any prompts you chose to keep. Known secrets "
                    "are removed.",
}


def _saved(name: str = SECTION) -> Mapping[str, Any]:
    raw = config.raw_section(name)
    return raw if isinstance(raw, Mapping) else {}


def serving(now: Optional[float] = None) -> str:
    """What may be served now: the ONE gate (module doc). Anything this can not read is ``off``."""
    saved, now = _saved(), time.time() if now is None else now
    serve = saved.get("serve")
    if serve == THIS_DASHBOARD:
        return THIS_DASHBOARD
    if serve != ON:
        return OFF
    until = _saved(STAMP_SECTION).get("on_until")
    if isinstance(until, (int, float)) and not isinstance(until, bool) and 0 < until - now <= ON_FOR_SECONDS:
        return ON
    return THIS_DASHBOARD if saved.get("replaced") == THIS_DASHBOARD else OFF


def allows(*, dashboard_page: bool, served: Optional[str] = None) -> bool:
    """Whether the switch lets this caller read conversation text now: ``on``, or ``this-dashboard`` for Blackbox's own
    page (a paired browser, *dashboard_page*); *served* is :func:`serving`'s answer when the caller has it. The ONE
    decision every read of it takes: v1's conversation reads and the dashboard's old activity reads (BB-134)."""
    served = serving() if served is None else served
    return served == ON or (served == THIS_DASHBOARD and dashboard_page)


def on_until() -> Optional[float]:
    """When ``on`` ends, while it is in force; None otherwise."""
    until = _saved(STAMP_SECTION).get("on_until")
    return float(until) if serving() == ON and isinstance(until, (int, float)) else None


def validate(raw: Any, errors: list[str]) -> dict[str, Any]:
    """The settings writer's validator for ``conversation_text``: ``{"serve": one of SERVE}`` only. Deterministic for
    the same request and the same state (no clock): the approvals judge digests what this answers."""
    if not isinstance(raw, Mapping) or set(raw) != {"serve"} or raw.get("serve") not in SERVE:
        errors.append(f"{SECTION} takes only serve: one of {', '.join(SERVE)}")
        return {}
    wanted, was = raw["serve"], serving()
    replaced = ""
    if wanted == ON:   # what "on" falls back to when it ends: the value it replaced (kept when renewed)
        replaced = was if was != ON else str(_saved().get("replaced") or "")
    return {"serve": wanted, "replaced": replaced}


def validate_stamp(raw: Any, errors: list[str]) -> dict[str, Any]:
    """The settings writer's validator for ``conversation_text_stamp``: only :func:`stamp` may write it."""
    if not _STAMPING.get() or not isinstance(raw, Mapping) or set(raw) != {"on_until", "history"}:
        errors.append(f"{STAMP_SECTION} is written only by Blackbox, right after the switch changed")
        return {}
    return {"on_until": float(raw["on_until"]), "history": list(raw["history"])[-MAX_HISTORY:]}


def stamp(was: str, now: Optional[float] = None) -> bool:
    """Right after a change of ``serve`` applied (*was*: what was served before it): ``on``'s end time and one more
    line of the consent history. True when it was saved."""
    from ...kernel import settings
    now = time.time() if now is None else now
    serve = str(_saved().get("serve") or OFF)
    history = [row for row in _saved(STAMP_SECTION).get("history") or () if isinstance(row, Mapping)]
    section = {"on_until": now + ON_FOR_SECONDS if serve == ON else 0.0,
               "history": [*history, {"at": now, "from": was, "to": serve}][-MAX_HISTORY:]}
    token = _STAMPING.set(True)
    try:
        return bool(settings.write_settings({STAMP_SECTION: section}).get("ok"))
    finally:
        _STAMPING.reset(token)


def weakening(proposed: Any) -> list[str]:
    """The approvals judge: a step up (off → this-dashboard → on), and turning ``on`` again (it renews the 24 hours),
    asks the person in :data:`WORDS`; any step down applies at once."""
    wanted = proposed.get("serve") if isinstance(proposed, Mapping) else None
    if wanted not in (THIS_DASHBOARD, ON):
        return []
    was = serving()
    if _RANK[wanted] > _RANK[was] or wanted == ON:
        return [PrivacyReason(WORDS[wanted])]
    return []


__all__ = ["MAX_HISTORY", "OFF", "ON", "ON_FOR_SECONDS", "SECTION", "SERVE", "STAMP_SECTION", "THIS_DASHBOARD", "WORDS",
           "on_until", "serving", "stamp", "validate", "validate_stamp", "weakening"]
