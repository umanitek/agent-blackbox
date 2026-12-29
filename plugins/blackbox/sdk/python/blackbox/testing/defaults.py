"""What the FakeEngine answers for an operation it has no behaviour of its own for.

The fake's own behaviour (``FakeEngine.OWN``: the check, events, findings, held changes, settings, asks, agents, jobs)
stays as it is. Every other public operation answers what the test scripted for it (``FakeEngine.answer``), else
the spec's example (:mod:`.examples`: every field there, a value of its type: a shape, never data). A change is
recorded (``FakeEngine.changes``) and, with ``hold_changes``, one that may wait for the person is held (428) until it
is approved, like the fake's own. :data:`NOT_SERVED` names, with the reason, each operation a fake can not honestly
stand in for; it answers 501.
"""

from __future__ import annotations

import copy
from typing import Iterable

from .examples import EXAMPLES
from .serving import plain

#: Operations a fake can not stand in for, each with its reason (the conformance guard reads every reason).
NOT_SERVED = {
    "approvals.answer": "only the person answers a held change, through the signed companion app on the real "
                        "engine; in a test, fake.approve(id) or fake.deny(id) stands in for them",
    "approvals.challenge": "the person's confirmation step of a held change runs on the real engine only; in a test, "
                           "fake.approve(id) or fake.deny(id) stands in for the whole answer",
    "approvals.confirm": "the person's confirmation step of a held change runs on the real engine only; in a test, "
                         "fake.approve(id) or fake.deny(id) stands in for the whole answer",
}


def served(operations: Iterable[str]) -> tuple[str, ...]:
    """Every one of *operations* (the public route table's) but those :data:`NOT_SERVED`."""
    return tuple(op for op in operations if op not in NOT_SERVED)


def example(operation: str) -> object:
    """A fresh copy of *operation*'s example answer."""
    return copy.deepcopy(EXAMPLES[operation])


def scripted(answer: object, many: bool) -> object:
    """A test's *answer* as the wire carries it: a record or a dict, or for a list route a page of them."""
    if many and isinstance(answer, (list, tuple)):
        return {"items": plain(list(answer)), "next_cursor": None}
    return plain(answer)


__all__ = ["NOT_SERVED", "example", "scripted", "served"]
