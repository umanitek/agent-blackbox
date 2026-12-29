"""A freeze asked while a lift of the held one is on its way is never lost.

The person freezes, asks to lift it, and freezes again before the root helper acted on the lift. The second freeze
used to be answered with the held one, and the helper then lifted that: the machine ran open after an emergency stop.
Contracts, in both orders of the race (the helper read the lift before the second freeze, or never saw it):

* a freeze stands once the helper is done, and the agents' pause is never off in between;
* a full freeze is never replaced or weakened: a local freeze neither cancels the organisation's release of it nor
  takes the place of another full freeze that waits, while a full one takes a waiting local one's place;
* a lift remembered for a helper that was away does not lift after a newer freeze;
* one later unfreeze ends all of it, also when the helper had read the second freeze already;
* the file these requests wait in is the person's alone (it can hold a release code), an older version's too.

``Helper`` below follows the helper's own cycle (``daemon/freezing.rs``, ``freeze_requests``): the plan's freeze is
looked at first and left alone while another is held, then the lift is acted on once. Nothing is executed.
"""

from __future__ import annotations

import os
import stat
import time

import pytest

from plugins.blackbox.shields.network.ssh_access import api, freezing, frozen_mark, report_part, requests

CODE = "SECRET-CODE-1234"
OTHER_CODE = "OTHER-CODE-5678"


class Helper:
    """The root helper's freeze: reads the plan, runs a cycle, reports. *held*: the request it took."""

    def __init__(self) -> None:
        self.plan: dict = {"request": None, "unfreeze": None}
        self.held: dict | None = None
        self.last_id = ""
        self.seen: set[str] = set()
        self.handled: set[str] = set()
        self.answered: list[str] = []

    def read(self) -> Helper:
        self.plan = requests.plan_requests()
        return self

    def cycle(self) -> Helper:
        request, lift = self.plan["request"], self.plan["unfreeze"]
        if request and self.held is None and request["freeze_id"] not in self.seen:
            self.seen.add(request["freeze_id"])
            self.held, self.last_id = request, request["freeze_id"]
        if lift and lift["request_id"] not in self.handled:
            self.handled.add(lift["request_id"])
            self.answered.append(lift["request_id"])
            if self.held and lift["freeze_id"] == self.held["freeze_id"] and self._lifts(lift):
                self.held = None
        return self

    def _lifts(self, lift: dict) -> bool:
        assert self.held is not None
        return self.held["level"] == "trusted" or (
            lift["by"] == "code" and freezing.release_code_hash(lift["release_code"]) == self.held["release_code_hash"])

    def report(self) -> Helper:
        now, on = time.time(), self.held is not None
        freeze = {"supported": True, "applied": on, "in_effect": on, "error": None, "frozen": on, "freeze_id": self.last_id}
        if self.held:
            freeze.update({key: self.held[key] for key in ("level", "by", "reason", "since", "auto_release_at", "organisation")}, trigger="")
        part = report_part.validate({"level": "flag", "answered": self.answered, "freeze": freeze,
                                     "control": {"supported": True, "applied": True, "in_effect": True, "error": None}}, now)
        report_part.record(part, now)
        self.answered = []
        return self

    def settle(self) -> Helper:
        """Runs on until nothing changes any more."""
        for _ in range(4):
            self.read().cycle().report()
        return self


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "bb" / "network-shield").mkdir(parents=True)
    return tmp_path


def _held(level: str = "trusted", by: str = "local") -> tuple[Helper, str]:
    """A helper holding a freeze of *level*, reported."""
    asked = freezing.freeze(level, by, "first", release_code_hash=freezing.release_code_hash(CODE) if level == "full" else "")
    helper = Helper().read().cycle().report()
    assert helper.held and helper.held["freeze_id"] == asked.freeze_id
    return helper, asked.freeze_id


def _full(code: str):
    return freezing.freeze("full", "organisation", "incident", release_code_hash=freezing.release_code_hash(code), organisation="Acme")


# ------------------------------------------------------------------ the race, both orders


@pytest.mark.parametrize("by", ["local", "organisation"])
def test_a_second_freeze_before_the_helper_read_the_lift_keeps_the_held_one(by):
    helper, first = _held(by=by)
    freezing.unfreeze(by="local")
    assert freezing.freeze("trusted", "local", "again").frozen
    helper.settle()
    assert helper.held and helper.held["freeze_id"] == first, "the helper lifted the freeze that was asked again"
    assert freezing.freeze_state().in_effect and frozen_mark.frozen()


@pytest.mark.parametrize("acted_before", [True, False], ids=["lifted already", "read, not lifted yet"])
def test_a_second_freeze_after_the_helper_read_the_lift_is_taken_next(acted_before):
    helper, first = _held()
    freezing.unfreeze(by="local")
    helper.read()
    if acted_before:
        helper.cycle()
    freezing.freeze("trusted", "local", "again")
    helper.cycle().report()                                     # lifts the first; its plan does not carry the second yet
    assert helper.held is None
    assert frozen_mark.frozen() and freezing.freeze_state().frozen, "open while the second freeze waits"
    helper.settle()
    assert helper.held and helper.held["freeze_id"] != first, "the second freeze was lost"
    assert freezing.freeze_state().in_effect and frozen_mark.frozen()


def test_a_report_that_lands_while_the_freeze_is_asked_does_not_lose_it(monkeypatch):
    """The helper's answer is recorded between the freeze's two reads (the state, and what is on its way)."""
    helper, _first = _held()
    freezing.unfreeze(by="local")
    helper.read().cycle()
    real, landed = freezing.freeze_state, []

    def state_then_report(*args):
        state = real(*args)
        if not landed:
            landed.append(True)
            helper.report()
        return state

    monkeypatch.setattr(freezing, "freeze_state", state_then_report)
    freezing.freeze("trusted", "local", "again")
    helper.settle()
    assert helper.held and frozen_mark.frozen()


# ------------------------------------------------------------------ one later unfreeze ends it


@pytest.mark.parametrize("read_before", [True, False], ids=["helper read the lift", "helper never saw the lift"])
def test_one_later_unfreeze_ends_everything(read_before):
    helper, _first = _held()
    freezing.unfreeze(by="local")
    if read_before:
        helper.read().cycle()
    freezing.freeze("trusted", "local", "again")
    helper.settle()
    freezing.unfreeze(by="local")
    helper.settle()
    assert helper.held is None and not frozen_mark.frozen() and not freezing.freeze_state().frozen


@pytest.mark.parametrize("reported", [True, False], ids=["the lift was reported", "nothing reported yet"])
def test_one_unfreeze_also_ends_a_second_freeze_the_helper_had_already_read(reported):
    """The second freeze is dropped here while the helper's plan still carries it: it is lifted when it shows up."""
    helper, _first = _held()
    freezing.unfreeze(by="local")
    helper.read().cycle()
    freezing.freeze("trusted", "local", "again")
    helper.read()
    if reported:
        helper.report()
    freezing.unfreeze(by="local")
    helper.report()                                             # still from before it took the second one
    helper.cycle().report()                                     # takes it from the plan it had read
    helper.settle()
    assert helper.held is None and not frozen_mark.frozen() and not freezing.freeze_state().frozen


# ------------------------------------------------------------------ a full freeze


def test_a_local_freeze_neither_cancels_nor_replaces_a_full_freeze_being_released():
    """The organisation's release stands (the person could not ask it again); the local freeze follows it."""
    helper, first = _held("full", "organisation")
    freezing.unfreeze(by="code", release_code=CODE)
    answer = freezing.freeze("trusted", "local", "mine")
    assert answer.freeze_id == first and answer.level == "full"
    helper.cycle().report()
    assert helper.held and helper.held["level"] == "full", "nothing weaker while the release is not acted on"
    helper.settle()
    assert helper.held and helper.held["level"] == "trusted" and frozen_mark.frozen()
    freezing.unfreeze(by="local")
    helper.settle()
    assert helper.held is None and not frozen_mark.frozen()


def test_a_wrong_release_leaves_the_full_freeze_and_the_right_one_ends_both():
    helper, first = _held("full", "organisation")
    freezing.unfreeze(by="code", release_code="WRONG")
    freezing.freeze("trusted", "local", "mine")
    helper.settle()
    assert helper.held and helper.held["freeze_id"] == first
    freezing.unfreeze(by="code", release_code=CODE)
    helper.settle()
    assert helper.held is None and not frozen_mark.frozen()


def test_a_full_freeze_that_waits_is_not_replaced_by_a_local_one():
    helper, first = _held()
    _full(OTHER_CODE)                                           # no signed order: answered with the held one, not stored
    freezing.unfreeze(by="local")
    _full(OTHER_CODE)                                           # a lift is on its way: this one waits
    freezing.unfreeze(by="local")                               # can not drop the full one
    freezing.freeze("trusted", "local", "mine")
    waiting = requests.pending_freeze()
    assert waiting is not None and waiting.level == "full", "a local freeze took the full one's place"
    helper.settle()
    assert helper.held and helper.held["freeze_id"] == first, "the lift was cancelled by the newer freeze"


@pytest.mark.parametrize("read_before", [True, False], ids=["helper read the release", "helper never saw the release"])
def test_a_full_freeze_takes_the_place_of_a_local_one_that_waits(read_before):
    """The organisation releases its freeze, the person freezes, and the organisation freezes fully again."""
    helper, _first = _held("full", "organisation")
    freezing.unfreeze(by="code", release_code=CODE)
    if read_before:
        helper.read()
    freezing.freeze("trusted", "local", "mine")
    _full(OTHER_CODE)
    waiting = requests.pending_freeze()
    assert waiting is not None and waiting.level == "full", "the organisation's new freeze was not kept"
    helper.cycle().report()
    helper.settle()
    assert helper.held and helper.held["level"] == "full" and frozen_mark.frozen()


def test_a_full_freeze_takes_a_waiting_local_one_s_place_when_no_lift_waits_any_more():
    """The local freeze took the lift back, but the helper had read it: the full one must be what follows."""
    helper, _first = _held()
    freezing.unfreeze(by="local")
    helper.read()
    freezing.freeze("trusted", "local", "again")
    assert not requests.lift_asked_for()
    _full(OTHER_CODE)
    helper.cycle().report()
    helper.settle()
    assert helper.held and helper.held["level"] == "full" and frozen_mark.frozen()


# ------------------------------------------------------------------ the file


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.skipif(os.name == "nt", reason="Windows files carry no POSIX mode")
def test_the_requests_are_readable_by_the_person_alone(home):
    path = home / "bb" / "network-shield" / "ssh-requests.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o644)                                           # as an older version left it
    _held("full", "organisation")
    freezing.unfreeze(by="code", release_code=CODE)
    assert CODE in path.read_text(encoding="utf-8") and _mode(path) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="Windows files carry no POSIX mode")
def test_a_file_an_older_version_left_is_closed_without_a_new_freeze(home):
    path = home / "bb" / "network-shield" / "ssh-requests.json"
    requests.ask_unfreeze("a" * 32, "code", "", CODE)
    path.chmod(0o644)
    assert (requests.plan_requests()["unfreeze"] or {})["release_code"] == CODE, "what waits in it is kept"
    assert _mode(path) == 0o600
    path.unlink()
    assert requests.plan_requests() == {"request": None, "unfreeze": None}


# ------------------------------------------------------------------ a remembered lift, and what is said


def test_a_lift_remembered_for_an_absent_helper_does_not_lift_after_a_newer_freeze(monkeypatch):
    helper, first = _held()
    with monkeypatch.context() as away:
        away.setattr(report_part, "helper_holds", lambda *_a: False)        # the helper is away
        freezing.unfreeze(by="local")
    freezing.freeze("trusted", "local", "again")
    helper.report().settle()                                    # back, still holding the first
    assert helper.held and helper.held["freeze_id"] == first, "the older lift opened the machine for a moment"
    assert frozen_mark.frozen()


def test_the_answer_says_a_new_freeze_waits_behind_the_held_one():
    _held()
    assert "new freeze" not in api._shown(freezing.freeze_state())["detail"]
    freezing.unfreeze(by="local")
    shown = api._freeze({})
    assert shown["frozen"] and shown["agents_paused"]
    assert "new freeze" in shown["detail"] and "Lifting it was asked" not in shown["detail"]


def test_freezing_again_and_again_asks_for_one_new_freeze_at_most():
    helper, _first = _held()
    freezing.freeze("trusted", "local", "no lift on its way")
    assert requests.pending_freeze() is None, "a held freeze needs no second one"
    freezing.unfreeze(by="local")
    freezing.freeze("trusted", "local", "again")
    asked = requests.pending_freeze()
    freezing.freeze("trusted", "local", "and again")
    assert asked is not None and requests.pending_freeze() == asked
    helper.settle()
    assert helper.held and frozen_mark.frozen()
