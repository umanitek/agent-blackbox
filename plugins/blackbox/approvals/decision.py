"""``decide``: the one decision for a change that may turn protection down — refused, too long to show, applied, or
held for the person (lifted from the dashboard's gate, ``dashboard/approval_routes.Gate``, so the engine's v1 changes
decide the same way; no behaviour change).

Usage::

    decision = approvals.decide(route, payload, body, approvals.STORE, approvals.Current.read())
    decision.outcome        # REFUSED (.problems) | TOO_LONG | APPLY | HELD (.held, .reasons)

*route* and *payload* are the change as the judge reads it (``weakening.judge``); *body* is its exact bytes (the
approval binds them, less the fields the shield never lets an approval keep: ``weakening.bound_body``). A change with no reasons applies at once; one approved before with this exact body and the same
whole meaning applies ONCE (``Approvals.consume``); any other weakening change is held. Call it inside one
``shields.one_resolution()`` and ``attach.one_discovery()``, so the judge, the person and the write see the same
paths and agents.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Optional

from . import system_prompt
from .held import Held
from .store import Approvals
from .weakening import Current, bound_body, judge

REFUSED, TOO_LONG, APPLY, HELD = "refused", "too-long", "apply", "held"
#: The four outcomes a decision has.
Outcome = Literal["refused", "too-long", "apply", "held"]


@dataclass(frozen=True)
class Decision:
    """What to do with one change (module doc)."""

    outcome: Outcome
    problems: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    held: Optional[Held] = None


def decide(route: str, payload: Any, body: bytes, store: Approvals, current: Current) -> Decision:
    verdict = judge(route, payload, current)
    if verdict.problems:   # checked once, here: the route could read the same body another way later
        return Decision(REFUSED, problems=tuple(verdict.problems))
    reasons = list(verdict.reasons)
    if not system_prompt.fits(reasons):
        return Decision(TOO_LONG, reasons=tuple(reasons))
    body = bound_body(route, payload, body)   # never a secret the shield checks itself (a release code)
    if not reasons or store.consume(route, body, verdict.meaning):
        return Decision(APPLY)
    return Decision(HELD, reasons=tuple(reasons), held=store.hold(route, body, reasons, verdict.meaning))


__all__ = ["APPLY", "HELD", "REFUSED", "TOO_LONG", "Decision", "decide"]
