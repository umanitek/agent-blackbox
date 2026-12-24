"""The companion app keeps its approval key in memory only, so it comes back with a fresh key at each start.

The app makes a new key at every start and keeps none on disk (DEC-336), so after a restart it has no old key to
prove a new one with. The dashboard may still be running and still hold the old key.

* Where apps are pinned and a key is in force, a fresh key needs the old key's proof or the person's yes (the
  key-replacement rule: ``test_blackbox_approvals_key_in_force.py``).
* DG1, where nothing is pinned: a fresh key while one is paired is held for the person and replaces the current key
  once they confirm it. It is never refused outright, so the app can show the person what to confirm.
* AZ1, where nothing is pinned: since a fresh key is held, any caller could raise a "pair in place" prompt at any
  time. So no pairing is held for a caller that is no program at all to the shared check: one an agent started,
  one whose parents could not be read, one that runs automated or in an agent's scope.
* DG2: while a pin exists, any other app's pairing is held as "replace your paired app X with Y". While the
  pinned app's own pairing waits or is done, that replacement is contested. One password prompt can not tell the
  person's app from another program asking beside it.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from plugins.blackbox.approvals import store as store_mod
from plugins.blackbox.approvals.companion import Caller
from plugins.blackbox.approvals.store import Approvals, answer_message, pair_message, sign
from tests.plugins._approvals import UNPINNED, pair_confirmed, unpinned_store
from tests.plugins._companion_pins import (APP, COMPANION, FIRST_KEY, OTHER, PROGRAMS, PROGRAMS_KEY, RESIGNED,
                                           SECOND_KEY, StandIn, paired_store)

SETTINGS, AUDIT = "/api/settings", b'{"mode":"audit"}'


@pytest.fixture
def pins(tmp_path):
    return StandIn(tmp_path)


def _answers(store: Approvals, held, key: bytes, caller: Caller) -> bool:
    return store.answer(held.id, True, sign(key, answer_message("approve", held)), caller=caller)


# ------------------------------------------------------------- DG1: the pinned app, restarted


def test_a_fresh_key_with_a_proof_that_does_not_fit_is_never_paired(pins):
    store = paired_store(pins)
    assert not store.pair(SECOND_KEY.hex(), "00" * 32, caller=pins.caller(APP))
    assert not store.pair(SECOND_KEY.hex(), sign(PROGRAMS_KEY, pair_message(SECOND_KEY.hex())), caller=pins.caller(APP))


# ------------------------------------------------------------- DG1: where nothing is pinned


def test_where_nothing_is_pinned_a_fresh_key_is_held_and_replaces_the_paired_one_once_confirmed():
    store = Approvals()
    assert pair_confirmed(store, FIRST_KEY)
    waiting = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    assert not store.pair(SECOND_KEY.hex(), caller=UNPINNED)
    held = store.hold_pair(SECOND_KEY.hex(), caller=UNPINNED)
    assert held is not None and held.reasons[0].startswith(store_mod.REPAIR_REASON)
    assert not store.pair(SECOND_KEY.hex(), caller=UNPINNED)   # still not confirmed: the old key stays
    assert _answers(store, waiting, FIRST_KEY, UNPINNED)
    assert store.approve_confirmed(held.id) and store.pair(SECOND_KEY.hex(), caller=UNPINNED)
    other = store.hold(SETTINGS, b'{"mode":"off"}', ["Turn protection off"])
    assert not _answers(store, other, FIRST_KEY, UNPINNED) and _answers(store, other, SECOND_KEY, UNPINNED)


def test_the_pairing_route_holds_a_fresh_key_for_the_person_never_a_403():
    store = unpinned_store()
    from plugins.blackbox.dashboard import approval_routes
    app = FastAPI()
    approval_routes.register(app, store=store)
    client = TestClient(app)
    assert pair_confirmed(store, FIRST_KEY)
    answer = client.post("/api/companion/approvals/pair", json={"key": SECOND_KEY.hex()})
    assert answer.status_code == approval_routes.HELD_STATUS
    assert answer.json()["approval"]["reasons"][0].startswith(store_mod.REPAIR_REASON)


# ------------------------------------------------------------- DG2: another app, while a pin exists


def test_another_apps_pairing_is_held_as_a_replacement_naming_both_apps(pins):
    paired_store(pins)
    restarted = Approvals(companion=pins)   # a new dashboard run: the pinned app has not paired yet
    held = restarted.hold_pair(PROGRAMS_KEY.hex(), caller=pins.caller(OTHER))
    reason = held.reasons[0]
    assert reason.startswith(store_mod.REPLACE_REASON)
    assert COMPANION.identifier in reason and PROGRAMS[OTHER].identifier in reason
    assert reason.index(COMPANION.identifier) < reason.index(PROGRAMS[OTHER].identifier)   # replace X with Y
    assert not restarted.contested(held.id)
    assert restarted.approve_confirmed(held.id) and restarted.pair(PROGRAMS_KEY.hex(), caller=pins.caller(OTHER))
    assert pins.saved() == PROGRAMS[OTHER]


def test_a_replacement_is_contested_while_the_pinned_apps_own_pairing_is_done(pins):
    store = paired_store(pins)   # the pinned app paired in this run
    held = store.hold_pair(PROGRAMS_KEY.hex(), caller=pins.caller(OTHER))
    assert held is not None and held.reasons[0].startswith(store_mod.REPLACE_REASON)
    assert store.contested(held.id) and not store.approve_confirmed(held.id)
    assert pins.saved() == COMPANION


def test_a_replacement_is_contested_while_the_pinned_apps_own_pairing_waits(tmp_path):
    StandIn(tmp_path).save(COMPANION)
    store = Approvals(companion=StandIn(tmp_path))
    unchecked = Caller(APP, True, COMPANION, None)   # the pinned app, whose pin could not be checked this time
    own = store.hold_pair(FIRST_KEY.hex(), caller=unchecked)
    other = store.hold_pair(PROGRAMS_KEY.hex(), caller=store.companion.caller(OTHER))
    assert own is not None and other is not None
    assert not own.reasons[0].startswith(store_mod.REPLACE_REASON)   # the pinned app itself replaces nothing
    assert store.contested(other.id) and not store.approve_confirmed(other.id)


def test_a_re_signed_app_vouched_for_by_the_paired_key_is_not_contested(pins):
    """The paired app itself hands over to its re-signed build (DEC-317): the proof comes from the key in force."""
    store = paired_store(pins)
    held = store.hold_pair(SECOND_KEY.hex(), sign(FIRST_KEY, pair_message(SECOND_KEY.hex())), caller=pins.caller(RESIGNED))
    assert held.reasons[0].startswith(store_mod.REPLACE_REASON) and not store.contested(held.id)


# ------------------------------------------------------------- AZ1: where nothing is pinned, never for an agent


@pytest.mark.parametrize("asker", [
    {"agent": "claude-code"},                     # an agent started it
    {"read": False},                              # its parents could not be read
    {"automated": "DYLD_INSERT_LIBRARIES"},       # it runs automated
    {"scope": "claude-code"},                     # it runs in an agent's scope
])
def test_where_nothing_is_pinned_no_pairing_is_held_for_a_caller_that_is_no_program(monkeypatch, tmp_path, asker):
    from plugins.blackbox.agent_hooks import Asker
    from plugins.blackbox.approvals import companion
    from plugins.blackbox.dashboard import approval_routes
    monkeypatch.setattr(companion.code_signing.pinned, "SUPPORTED", False)   # Linux, Windows: nothing is pinned
    store = Approvals(companion=companion.CompanionPin(home=lambda: tmp_path))
    fields = {"pid": 41, "program": "/opt/companion/companion", "signer": "", "agent": "", **asker}
    caller = approval_routes.companion_caller(Asker(**fields), store)
    assert not caller.enforced
    assert store.hold_pair(FIRST_KEY.hex(), caller=caller) is None   # not even a first pairing
    assert pair_confirmed(store, FIRST_KEY)
    assert store.hold_pair(SECOND_KEY.hex(), caller=caller) is None   # nor a fresh key in place of the paired one
    assert store.waiting() == []


def test_where_nothing_is_pinned_the_persons_own_program_is_still_held_its_pairing(monkeypatch, tmp_path):
    from plugins.blackbox.agent_hooks import Asker
    from plugins.blackbox.approvals import companion
    from plugins.blackbox.dashboard import approval_routes
    monkeypatch.setattr(companion.code_signing.pinned, "SUPPORTED", False)
    store = Approvals(companion=companion.CompanionPin(home=lambda: tmp_path))
    caller = approval_routes.companion_caller(Asker(41, "/opt/companion/companion", "", ""), store)
    assert store.hold_pair(FIRST_KEY.hex(), caller=caller) is not None
