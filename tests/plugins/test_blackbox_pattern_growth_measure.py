"""How :mod:`_blackbox_pattern_growth` measures a pattern's growth holds under load (BB-141). Contracts:

* a stretch of load (every application inside it costs three times as much, as on a loaded bench) never makes a
  pattern whose cost follows its text read steeper than :data:`test_blackbox_linear_patterns.STEEPEST`: the small and
  the large text are read in turn, several times, and the minimums compared — the bound is never loosened;
* the same stretch never makes a pattern whose cost is the square of its text read gentle;
* real patterns: an open gap (``a[^;]*b``, re-read from every start) reads steep, the bounded one does not.

The first two run on a fake CPU clock (deterministic: what a pattern costs is the model's, the load is the test's).
"""

from __future__ import annotations

import re

import pytest

from tests.plugins import _blackbox_pattern_growth as growth
from tests.plugins.test_blackbox_linear_patterns import STEEPEST


class _Clock:
    """CPU seconds that advance only when the fake pattern runs; inside [start, end) every run costs three times."""

    def __init__(self, start: float, end: float) -> None:
        self.now, self.start, self.end = 0.0, start, end

    def process_time(self) -> float:
        return self.now

    def spend(self, seconds: float) -> None:
        self.now += seconds * (3 if self.start <= self.now < self.end else 1)


class _Pattern:
    """A pattern whose cost is a model of its text's length: *power* 1 follows it, 2 is its square."""

    pattern, flags = "a+", 0

    def __init__(self, clock: _Clock, power: int) -> None:
        self.clock, self.power = clock, power

    def search(self, text: str) -> None:
        self.clock.spend(2e-6 * len(text) ** self.power / 4096 ** (self.power - 1))


def _reading(monkeypatch, power: int, load: tuple[float, float]) -> float:
    clock = _Clock(*load)
    monkeypatch.setattr(growth.time, "process_time", clock.process_time)
    pattern = _Pattern(clock, power)
    return growth.worst(growth.measured(pattern, "search", {"'a' * n": lambda n: "a" * n})).factor


#: Stretches of load, in fake CPU seconds from the start of the measurement: short ones (up to 60 ms) anywhere, one
#: over the small text's first readings only, one from the large text's first reading on (a lane that grows busier
#: as it runs), and one over everything.
LOADS = [(0.0, 0.03), (0.0, 0.06), (0.03, 0.09), (0.06, 0.12), (0.1, 0.16), (0.012, 0.4), (0.0, 10.0)]


@pytest.mark.parametrize("load", LOADS, ids=[f"{start}-{end}" for start, end in LOADS])
def test_load_never_makes_a_linear_pattern_read_steep(monkeypatch, load):
    assert _reading(monkeypatch, 1, load) <= STEEPEST


@pytest.mark.parametrize("load", LOADS, ids=[f"{start}-{end}" for start, end in LOADS])
def test_load_never_makes_a_square_pattern_read_gentle(monkeypatch, load):
    assert _reading(monkeypatch, 2, load) > STEEPEST


def test_a_real_open_gap_reads_steep_and_the_bounded_one_does_not():
    assert growth.steepest(re.compile(r"\bfrom\s+import\b[^;\n]*\bx\b"), "search").factor > STEEPEST
    assert growth.steepest(re.compile(r"\bfrom\s+import\b[^;\n]{0,160}\bx\b"), "search").factor <= STEEPEST
