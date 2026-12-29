"""A freeze that only waits for the root helper ends at its own automatic release time (BB-465).

The helper reads a release time already past as "none", so a freeze that waited behind another beyond its own time was
taken as one that never ends: freeze for an hour, unfreeze, freeze for ten minutes, and the computer stayed frozen.
Contracts:

* the helper never ends up holding a freeze without an end that was asked with one: a waiting one is not handed over
  once its time has come, nor so shortly before that a plan the helper read earlier could outlive it;
* a trusted one the helper took too late all the same is lifted;
* the agents' pause ends at that time, not before, with a helper reporting or without one, and the page says the same;
* a freeze the helper HOLDS ends by the helper's word alone.

``Helper`` follows the helper's own rules (``daemon/freezing.rs``, ``ssh_access/freeze.rs`` ``from_request``) on a clock
the test moves. Nothing is executed.
"""

from __future__ import annotations

import json
import time

import pytest

from plugins.blackbox.shields.network.ssh_access import freezing, frozen_mark, report_part, requests

CODE, WRONG = "SECRET-CODE-1234", "WRONG"
HOUR, MINUTE = 3600, 60
#: How often the helper reads the plan when nothing is watched (its ``PLAN_EVERY``).
PLAN_EVERY = 15


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class Helper:
    """The root helper: a cycle every second, a plan every *plan_every* seconds, a report after each plan."""

    def __init__(self, clock: Clock, plan_every: int = PLAN_EVERY) -> None:
        self.clock, self.plan_every = clock, plan_every
        self.plan: dict = {"request": None, "unfreeze": None}
        self.held: dict | None = None
        self.last_id = ""
        self.seen: set[str] = set()
        self.handled: set[str] = set()
        self.answered: list[str] = []

    def read(self) -> Helper:
        self.plan = json.loads(json.dumps(requests.plan_requests()))
        return self

    def cycle(self) -> Helper:
        now, request, lift = int(self.clock.now), self.plan["request"], self.plan["unfreeze"]
        if request and self.held is None and request["freeze_id"] not in self.seen:
            self.seen.add(request["freeze_id"])
            ends = request["auto_release_at"]
            self.held, self.last_id = {**request, "auto_release_at": int(ends) if ends > now else 0}, request["freeze_id"]
        if lift and lift["request_id"] not in self.handled:
            self.handled.add(lift["request_id"])
            self.answered.append(lift["request_id"])
            if self.held and lift["freeze_id"] == self.held["freeze_id"] and (
                    self.held["level"] == "trusted" or freezing.release_code_hash(lift["release_code"]) == self.held["release_code_hash"]):
                self.held = None
        if self.held and self.held["auto_release_at"] and now >= self.held["auto_release_at"]:
            self.held = None
        return self

    def report(self) -> Helper:
        now, on = self.clock.now, self.held is not None
        freeze = {"supported": True, "applied": on, "in_effect": on, "error": None, "frozen": on, "freeze_id": self.last_id}
        if self.held:
            freeze.update({key: self.held[key] for key in ("level", "by", "reason", "since", "auto_release_at", "organisation")}, trigger="")
        report_part.record(report_part.validate({"level": "flag", "answered": self.answered, "freeze": freeze, "control": {
            "supported": True, "applied": True, "in_effect": True, "error": None}}, now), now)
        self.answered = []
        return self

    def run(self, seconds: int) -> Helper:
        for second in range(1, seconds + 1):
            self.clock.now += 1
            if second % self.plan_every == 0:
                self.read().cycle().report()
            else:
                self.cycle()
        return self


@pytest.fixture
def clock(tmp_path, monkeypatch) -> Clock:
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "bb" / "network-shield").mkdir(parents=True)
    moved = Clock()
    monkeypatch.setattr(time, "time", moved)
    return moved


def _freeze(level: str, seconds: int):
    return freezing.freeze(level, "organisation" if level == "full" else "local", "r", auto_release_seconds=seconds,
                           release_code_hash=freezing.release_code_hash(CODE) if level == "full" else "")


def _lift(level: str, code: str = WRONG) -> None:
    freezing.unfreeze(by="local") if level == "trusted" else freezing.unfreeze(by="code", release_code=code)


def _held_then_waiting(clock: Clock, level: str, first: int, second: int) -> Helper:
    """A freeze of *first* seconds held, and one of *second* seconds waiting behind it (the full one's lift was refused)."""
    _freeze(level, first)
    helper = Helper(clock).read().cycle().report()
    assert helper.held
    _lift(level)
    _freeze(level, second)
    assert requests.pending_freeze() is not None
    return helper


def _open(helper: Helper) -> bool:
    return helper.held is None and not frozen_mark.frozen() and not freezing.freeze_state().frozen


# ------------------------------------------------------------------ behind a held freeze


@pytest.mark.parametrize("level", ["trusted", "full"])
def test_a_waiting_freeze_whose_time_passed_is_not_taken(clock, level):
    helper = _held_then_waiting(clock, level, HOUR, 10 * MINUTE)
    helper.run(HOUR - 2 * MINUTE)
    assert helper.held and frozen_mark.frozen() and freezing.freeze_state().frozen, "the held one stands to its own end"
    helper.run(4 * MINUTE)
    assert _open(helper), "the second freeze was taken after its time, without an end"


@pytest.mark.parametrize("level", ["trusted", "full"])
@pytest.mark.parametrize("sooner", range(-2, 17, 2))
def test_two_freezes_ending_seconds_apart_both_end_whatever_plan_the_helper_had_read(clock, level, sooner):
    """The waiting one's time comes *sooner* seconds before the held one ends; the helper acts on the plan it read last."""
    helper = _held_then_waiting(clock, level, 10 * MINUTE, 10 * MINUTE - sooner)
    clock.now += PLAN_EVERY // 2                                # its last plan is some seconds old when the held one ends
    helper.run(14 * MINUTE)
    assert _open(helper)


def test_a_waiting_freeze_that_still_has_time_is_taken_with_its_own_end(clock):
    helper = _held_then_waiting(clock, "trusted", 10 * MINUTE, HOUR)
    helper.run(20 * MINUTE)
    assert helper.held and helper.held["auto_release_at"], "it follows the first, and has an end"
    helper.run(HOUR - 22 * MINUTE)
    assert helper.held and frozen_mark.frozen(), "never early"
    helper.run(4 * MINUTE)
    assert _open(helper)


def test_the_page_no_longer_says_a_freeze_waits_once_its_time_has_passed(clock):
    helper = _held_then_waiting(clock, "trusted", HOUR, 10 * MINUTE)
    assert "new freeze waits" in freezing.freeze_parts(freezing.freeze_state()).detail
    helper.run(11 * MINUTE)
    parts = freezing.freeze_parts(freezing.freeze_state())
    assert "new freeze waits" not in parts.detail and parts.agents_paused and parts.network == "in_effect"


def test_a_trusted_freeze_taken_too_late_all_the_same_is_lifted(clock):
    """The dashboard was away for longer than the margin: the helper acts on an old plan."""
    helper = _held_then_waiting(clock, "trusted", 5 * MINUTE, 6 * MINUTE)
    helper.read()
    clock.now += 7 * MINUTE                                     # no plan and no report gets through
    helper.cycle().cycle()                                      # the first ends by its timer, the second is taken
    assert helper.held and not helper.held["auto_release_at"], "the case: held without an end"
    helper.report().run(MINUTE)
    assert _open(helper)


def test_an_order_whose_end_the_helper_counts_from_when_it_took_it_is_not_cut_short(clock):
    """Where an organisation is pinned the helper starts the order's time when it takes it: its end is later than asked."""
    _freeze("trusted", 5 * MINUTE)
    helper = Helper(clock).read()
    clock.now += 5 * MINUTE + 1
    request = helper.plan["request"]
    helper.held = {**request, "auto_release_at": int(clock.now) + 4 * MINUTE}
    helper.last_id = request["freeze_id"]
    helper.report().run(MINUTE)
    assert helper.held and frozen_mark.frozen() and freezing.freeze_state().frozen


# ------------------------------------------------------------------ with no helper to take it


@pytest.mark.parametrize("level", ["trusted", "full"])
@pytest.mark.parametrize("reports", [True, False], ids=["helper reports, never takes it", "no helper"])
def test_a_freeze_nobody_takes_ends_at_its_time_and_not_before(clock, level, reports):
    _freeze(level, HOUR)
    helper = Helper(clock)
    for later, frozen in ((HOUR - 1, True), (1, False)):
        clock.now += later
        if reports:
            helper.report()
        assert freezing.freeze_state().frozen is frozen
        assert frozen_mark.frozen() is frozen, "the page and the pause disagree"
    _freeze("trusted", 0)
    assert frozen_mark.frozen() and freezing.freeze_state().frozen, "a new freeze is a new one"


def test_the_pause_of_a_held_freeze_does_not_end_by_itself(clock):
    """The helper ends a freeze it holds: until it says so the agents stay paused, its time passed or not."""
    asked = _freeze("trusted", MINUTE)
    helper = Helper(clock).read().cycle().report()
    assert helper.held and helper.held["freeze_id"] == asked.freeze_id
    clock.now += 2 * MINUTE
    assert frozen_mark.frozen()
    _freeze("trusted", 0)                                       # asked again: the mark is put for the held one
    assert frozen_mark.frozen()


def test_a_short_freeze_is_still_handed_to_the_helper(clock):
    _freeze("full", 20)
    assert requests.plan_requests()["request"] is not None


@pytest.mark.parametrize("body", ["{", "[]", '{"until": "soon"}', '{"by": "local"}'])
def test_a_pause_whose_end_can_not_be_read_stands(clock, body):
    frozen_mark.mark_path().write_text(body, encoding="utf-8")
    assert frozen_mark.frozen()


def test_an_unfreeze_ends_a_pause_an_older_version_left_after_its_time(clock):
    """Such a mark carries no end; the page already says "not frozen"."""
    _freeze("trusted", MINUTE)
    frozen_mark.mark_path().write_text('{"by": "local"}', encoding="utf-8")
    clock.now += 2 * MINUTE
    assert not freezing.freeze_state().frozen and frozen_mark.frozen()
    freezing.unfreeze(by="local")
    assert not frozen_mark.frozen()


def test_an_unfreeze_does_not_end_the_pause_of_a_freeze_reported_meanwhile(clock, monkeypatch):
    """Nothing was frozen when the unfreeze looked; a report of a freeze the helper holds lands before it is done."""
    asked = _freeze("trusted", 0)
    helper = Helper(clock).read().cycle()
    requests.clear(asked.freeze_id)
    frozen_mark.remove()
    real = freezing.freeze_state

    def state_then_report(*args):
        state = real(*args)
        monkeypatch.setattr(freezing, "freeze_state", real)
        helper.report()
        return state

    monkeypatch.setattr(freezing, "freeze_state", state_then_report)
    freezing.unfreeze(by="local")
    assert freezing.freeze_state().frozen and frozen_mark.frozen(), "agents run on a frozen computer"


def test_an_order_on_top_of_a_held_freeze_does_not_give_the_pause_an_end(clock):
    """The helper holds a freeze without an end and goes silent; an organisation's timed order is asked meanwhile."""
    _freeze("trusted", 0)
    Helper(clock).read().cycle().report()
    freezing.freeze("full", "organisation", "incident", auto_release_seconds=10 * MINUTE, command_id="cmd-1",
                    release_code_hash=freezing.release_code_hash(CODE), order_expires_at=int(clock.now) + HOUR, order_signature="0" * 128)
    clock.now += 15 * MINUTE
    assert freezing.freeze_state().frozen and frozen_mark.frozen(), "the pause ended while the first freeze stands"
