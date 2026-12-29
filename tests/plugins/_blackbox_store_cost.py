"""How a store read's cost grows from a small store to a large one, measured so a loaded bench does not read as
growth (test support, BB-143).

A bench that is busy (other test files, another chat's run) stretches whatever runs while it is busy. Timed one
store after the other, a spike during the large store's runs alone read as growth: a keyed read failed its bound
once and passed on retry. So :func:`paired` measures CPU time (a process waiting for a core is not charged), runs
the two stores in turns (one small run, then one large, :data:`PAIRS` times: a slow spell falls on both) and keeps
the medians. :func:`grows_past` asks again before it says a read grew too much: a growth that does not repeat was
the bench, one that does is the plan. The bounds the tests hold stay their own.

Usage::

    cost = paired(lambda: run(small, query), lambda: run(large, query))
    cost.small, cost.large, cost.ratio      # median CPU seconds of each, and the median of the per-pair ratios
    if grows_past(lambda: paired(...), lambda cost: cost.large > floor and cost.ratio > bound): ...fail...
"""

from __future__ import annotations

import dataclasses
import statistics
import time
from typing import Callable

#: Small-then-large turns per measurement: an odd count, so the median is one real pair's.
PAIRS = 5
#: Measurements a read must fail in a row before it is said to grow: the first, and one more.
ATTEMPTS = 2


@dataclasses.dataclass(frozen=True)
class Cost:
    small: float   # median CPU seconds on the small store
    large: float   # median CPU seconds on the large store
    ratio: float   # median of the per-pair large / small ratios


def _cpu(run: Callable[[], object]) -> float:
    started = time.process_time()
    run()
    return time.process_time() - started


def paired(small: Callable[[], object], large: Callable[[], object], pairs: int = PAIRS) -> Cost:
    """The cost of *small* and *large*, run in turns *pairs* times (each a call that reads its store once)."""
    smalls, larges = [], []
    for _ in range(pairs):
        smalls.append(_cpu(small))
        larges.append(_cpu(large))
    ratios = [big / max(little, 1e-6) for little, big in zip(smalls, larges)]
    return Cost(statistics.median(smalls), statistics.median(larges), statistics.median(ratios))


def grows_past(measure: Callable[[], Cost], too_much: Callable[[Cost], bool], attempts: int = ATTEMPTS) -> Cost | None:
    """The last :class:`Cost` when *too_much* held for every one of *attempts* measurements; None as soon as one
    did not (that read grows within its bound)."""
    cost = None
    for _ in range(attempts):
        cost = measure()
        if not too_much(cost):
            return None
    return cost
