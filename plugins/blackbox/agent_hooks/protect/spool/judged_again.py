"""A spooled note's call judged again, in the mode it was decided in: what :mod:`..spool` records it with.

Usage::

    judged = judged_again(entry, refused=True)   # an ``events.Judged``; None: nothing to record
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Optional

from ....kernel import action_context
from ....kernel.agent_hosts import NOT_VERIFIED
from ....kernel.config import Mode
from .. import late_calls
from ..late_calls.answered import call_of, forget_answer

if TYPE_CHECKING:
    from .. import events

logger = logging.getLogger(__name__)


def _mode(entry: dict[str, Any], refused: bool) -> str:
    """The mode a spooled event is judged again in: the one it was decided in. WHY (BB-356, BB-289): judged in the mode
    of now, a refusal made in Block named no reason once the person had switched to Audit, so it never reached the
    protection log; and a call Audit let pass was told, in Block, as one Blackbox could not stop in time.
    No mode in the note (an older hook's, or a call not checked in time): a refusal is read as Block's, so what was found
    in it is named; anything else in the mode of now ("")."""
    said = entry.get("mode")
    if said in list(Mode):   # the note is the agent's to write: one of the two modes, or nothing
        return str(said)
    return Mode.BLOCK.value if refused else ""


def judged_again(entry: dict[str, Any], refused: bool, waited: bool = False) -> Optional[events.Judged]:
    """The judgement to record a spooled note with, in the mode it was decided in; None when there is nothing to record.

    The engine was asked about the call: only the hook's own note counts (``late_calls.signed``: whole, its mode too). It settles
    the answer held for it, and a *refused* one recorded as anything but a refusal is judged again and recorded after it: the
    engine's answer never reached the hook. The engine was never asked (it was away): the note is judged, once per call, and that
    judgement is no answer to the call itself, should its hook still ask: another program could have left the note under its id.
    For the same reason it is marked ``NOT_VERIFIED``.

    One that *waited* for its call's key (:mod:`.waiting`) and that key does not prove is recorded too, marked, and settles nothing:
    the engine's own answer is recorded beside it. WHY not dropped: a hook run again under the call's id may have brought another
    key, and the note may be a real refusal (DEC-459).

    WHY a *refused* one that its mode lets pass is judged once more in Block: an unsigned note is the agent's to write, and one word
    changed in it ("block" to "audit") would take its refusal off the protection log. No mode refuses less than Audit, so the
    note's mode was not the one it was refused in."""
    from .. import events   # late: events imports the guard
    body, mode = entry["body"], _mode(entry, refused)
    event, _reported = events.acting_event(events.validate(body))
    own = late_calls.signed(event, entry)
    if own is False and waited:
        late_calls.settle(event, own=False)
        judged = _judged_apart(mode, body, event)
        return judged and _not_verified(_refusing(judged, mode, body, event) if refused else judged)
    if own is False:
        logger.warning("blackbox: a spooled note about a call of %s was dropped: its hook did not write it", event["agent"])
        return None
    if late_calls.settled(event, own=own is True):
        return None   # one call, reported through two hook forms
    held = late_calls.settle(event, own=own is True)
    if held is not None:
        return held
    answer, judged = _judged_in(mode, body)
    if judged is not None and not own and (call := call_of(event)):
        forget_answer(judged.session, call)
    if judged is None and own and refused and answer.get("decision") != "block":
        judged = _judged_apart(mode, body, event)
    if judged is not None and refused:
        judged = _refusing(judged, mode, body, event)
    return judged if own or judged is None else _not_verified(judged)


def _refusing(judged: events.Judged, mode: str, body: dict[str, Any], event: dict[str, Any]) -> events.Judged:
    """*judged*, or the call judged in Block when *mode* let a refused one pass."""
    if judged.blocked or mode == Mode.BLOCK.value:
        return judged
    return _judged_apart(Mode.BLOCK.value, body, event) or judged


def _not_verified(judged: events.Judged) -> events.Judged:
    return replace(judged, event={**judged.event, NOT_VERIFIED: True})


def _judged_in(mode: str, body: dict[str, Any]) -> tuple[dict[str, Any], Optional[events.Judged]]:
    """*body* judged in *mode* ("": the mode of now) as the hook judges: the call ended long ago, so the person is never asked."""
    from .. import events   # late: events imports the guard
    with action_context.decided_in(mode):
        return events.judge_here(body)


def _judged_apart(mode: str, body: dict[str, Any], event: dict[str, Any]) -> Optional[events.Judged]:
    """A second judgement of *event*'s call: made without the call's id, or it is taken for the call just answered and nothing is
    recorded; the row keeps the id."""
    _answer, judged = _judged_in(mode, {**body, "tool_call_id": ""})
    return judged and replace(judged, event={**judged.event, "tool_call_id": event["tool_call_id"]})


__all__ = ["judged_again"]
