"""A fresh key never replaces the key in force without the old key's proof or the person's yes (the security review's
key-replacement rule).

The companion app keeps its key in memory only, so after it restarts it comes back with a fresh key and no old key to
prove it with. If the dashboard kept running, the old key is still in force. Until this fix the pinned app's fresh key
replaced it at once, with no proof and nobody asked: whatever process got the pinned app to send a key (it is judged
by its running code alone) then held the only key that answers held changes, an agent's own held changes included.

Contracts, where apps are pinned and a key is in force:

* a fresh key from the pinned app with no proof is not paired: it is held for the person, and the key in force stays;
* that fresh key can not answer a held change until the person confirms it; the key in force still can;
* a fresh key proved with the key in force pairs at once, as before;
* with NO key in force (the dashboard restarted), the pinned app still pairs its fresh key without asking, as before.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.approvals.store import Approvals, answer_message, pair_message, sign
from tests.plugins._companion_pins import APP, FIRST_KEY, SECOND_KEY, StandIn, paired_store

SETTINGS, AUDIT = "/api/settings", b'{"mode":"audit"}'


@pytest.fixture
def pins(tmp_path):
    return StandIn(tmp_path)


def _answers(store: Approvals, held, key: bytes, pins) -> bool:
    return store.answer(held.id, True, sign(key, answer_message("approve", held)), caller=pins.caller(APP))


def test_a_fresh_key_without_the_old_keys_proof_is_held_and_the_key_in_force_stays(pins):
    store = paired_store(pins)
    assert not store.pair(SECOND_KEY.hex(), caller=pins.caller(APP))
    held = store.hold_pair(SECOND_KEY.hex(), caller=pins.caller(APP))
    assert held is not None and held in store.waiting()
    assert store._key == FIRST_KEY   # tests may reach the store's internals


def test_the_fresh_key_can_not_answer_a_held_change_until_the_person_confirms_it(pins):
    store = paired_store(pins)
    waiting = store.hold(SETTINGS, AUDIT, ["Switch from Block to Audit mode"])
    store.pair(SECOND_KEY.hex(), caller=pins.caller(APP))
    assert not _answers(store, waiting, SECOND_KEY, pins)
    assert _answers(store, waiting, FIRST_KEY, pins)


def test_a_fresh_key_proved_with_the_key_in_force_pairs_at_once(pins):
    store = paired_store(pins)
    assert store.pair(SECOND_KEY.hex(), sign(FIRST_KEY, pair_message(SECOND_KEY.hex())), caller=pins.caller(APP))
    assert store._key == SECOND_KEY


def test_with_no_key_in_force_the_pinned_app_still_pairs_its_fresh_key_unasked(pins):
    paired_store(pins)
    restarted = Approvals(companion=pins)   # a new dashboard run: no key in memory, the pin on disk
    assert restarted.pair(SECOND_KEY.hex(), caller=pins.caller(APP))
