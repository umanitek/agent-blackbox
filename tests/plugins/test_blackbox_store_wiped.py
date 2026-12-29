"""A store that lost the records this machine verified never answers "clean".

A wiped or emptied store answers every lookup with no rows. Until the next refresh compared it, that
read as clean, so a listed package passed. A lookup that finds nothing now asks whether the assets
verified before are still there (``ruleset.live.presence.missing_from_store``).
"""

from __future__ import annotations

import pytest

from plugins.blackbox.ruleset import live
from plugins.blackbox.ruleset.live import presence
from tests.plugins.test_blackbox_live_lookup import GRAPHS, PART_A, PART_B, SCOPE
from tests.plugins.test_blackbox_live_lookup_store_tamper import WATCHED, _Node, _quiet_and_fresh, _RealStore, _refresh

pytest.importorskip("rdflib")

UNLISTED = ("npm", "left-pad", "1.3.0")


@pytest.fixture
def verified(monkeypatch):
    """The scope after two refreshes: both assets read twice and believed."""
    monkeypatch.setattr(presence, "WITNESS_SECONDS", 0.0)   # each lookup here asks, none rests on the one before
    node = _Node()
    return _refresh(node, _refresh(node, None, GRAPHS), GRAPHS)


def _ask(scope, graphs, package=WATCHED):
    return live.VerifiedLookup(scope, _RealStore(graphs)).dependencies([package])


@pytest.mark.parametrize("left", [{}, {PART_B: GRAPHS[PART_B]}], ids=["wiped", "one asset emptied"])
def test_a_listed_package_is_never_clean_once_its_record_is_wiped(verified, left):
    assert _ask(verified, GRAPHS).outcome == live.HIT
    answer = _ask(verified, left)
    assert answer.outcome == live.COULD_NOT_TELL, "a wiped threat reads as clean"
    assert "gone from the local store" in answer.reason


def test_an_indicator_lookup_in_a_wiped_store_could_not_tell_either(verified):
    assert live.VerifiedLookup(verified, _RealStore({})).iocs(["ioc:domain:unlisted.example"]).outcome == live.COULD_NOT_TELL


def test_an_unlisted_package_is_still_clean_in_a_whole_store(verified):
    assert _ask(verified, GRAPHS, UNLISTED).outcome == live.CLEAN


def test_a_machine_that_has_verified_no_asset_yet_answers_as_before():
    assert _ask(SCOPE, GRAPHS, UNLISTED).outcome == live.CLEAN


def test_a_yes_is_kept_a_few_seconds_and_a_no_never(verified, monkeypatch):
    monkeypatch.setattr(presence, "WITNESS_SECONDS", 60.0)
    monkeypatch.setattr(presence, "_all_there", {})

    class _Counting(_RealStore):
        asked = 0

        def select(self, sparql, *, timeout=None):
            self.asked += "EXISTS" in sparql
            return super().select(sparql, timeout=timeout)

    whole, wiped = _Counting(GRAPHS), _Counting({})

    def ask(store):
        return presence.missing_from_store(store, verified.asset_facts, verified.assertion_graphs)[0]
    assert ask(wiped) and ask(wiped) and wiped.asked == 2, "a no is asked again"
    assert ask(whole) == ask(whole) == ask(whole) == "" and whole.asked == 1


def test_a_wiped_store_raises_the_alarm_the_dashboard_and_status_show(verified, monkeypatch):
    from plugins.blackbox.dashboard.sync_meter import lookup_alarm
    from plugins.blackbox.ruleset.live import health
    _ask(verified, {})
    state = health.HEALTH.read()
    assert "gone from the local store" in state.problem(), "`blackbox status` prints this text"
    assert "gone from the local store" in lookup_alarm.finding(state.reason, state.since)["evidence"]


def test_a_check_the_store_did_not_answer_is_not_clean(verified):
    from plugins.blackbox.kernel.store import StoreAnswer

    class _Slow(_RealStore):
        def select(self, sparql, *, timeout=None):
            return StoreAnswer(None, "timeout") if "EXISTS" in sparql else super().select(sparql, timeout=timeout)
    answer = live.VerifiedLookup(verified, _Slow(GRAPHS)).dependencies([UNLISTED])
    assert (answer.outcome, answer.reason) == (live.COULD_NOT_TELL, "timeout")


# ------------------------------------------------ a refresh of a store that lost its records

ASSETS = [PART_A, PART_B]


def _rules(scope):
    """The compiled generation around *scope*, as every hook and the dashboard ask it."""
    from plugins.blackbox.ruleset import Ruleset
    from tests.plugins.test_blackbox_live_lookup import CG
    return Ruleset(context_graph_id=CG, verified_scope=scope)


def _refreshed(previous, graphs, confirmed, **listed):
    """*listed*: ``listed=`` every asset the node lists, under any status (default: none given)."""
    from tests.plugins.test_blackbox_live_lookup import CG
    return live.refresh_scope(_Node(), CG, previous=previous, confirmed=confirmed, suppressed=set(), revoked=set(),
                              store=_RealStore(graphs), **listed)


def _ask_all(scope, graphs, monkeypatch):
    """The outcomes of a package and an indicator lookup, through the generation."""
    from plugins.blackbox.ruleset.live import answering
    monkeypatch.setattr(answering, "StoreClient", lambda _url: _RealStore(graphs))
    rules = _rules(scope)
    return rules.dependency_rules([WATCHED]).outcome, rules.ioc_rules(["ioc:domain:unlisted.example"]).outcome


def test_a_lost_list_leaves_every_lookup_asking_and_keeping_its_hits(verified, tmp_path):
    """BB-095: with an asset gone from the node's list, a threat in the assets still there is found on
    every lookup (could not tell, its rule kept), not on one lookup in ten seconds."""
    from plugins.blackbox.ruleset.live.health import LookupHealth
    lost = _refreshed(verified, GRAPHS, [PART_A])
    assert lost.listing_problem
    lookup = live.VerifiedLookup(lost, _RealStore(GRAPHS), LookupHealth(tmp_path / "state.json"))
    answers = [lookup.dependencies([WATCHED]) for _ in range(3)]
    assert all(answer.outcome == live.COULD_NOT_TELL and answer.rules for answer in answers)


def test_status_the_dashboard_and_health_say_checks_still_run_and_name_the_missing_assets(verified, monkeypatch):
    """BB-095: while the store answers, no surface says verified checks are paused or the graph is down."""
    from plugins.blackbox import cli
    from plugins.blackbox.dashboard.sync_meter import lookup_alarm
    from plugins.blackbox.sync.meter import lookup_status
    from plugins.blackbox.kernel import health as operator
    from plugins.blackbox.ruleset.live import health
    lost = _refreshed(verified, GRAPHS, [PART_A])
    monkeypatch.setattr(cli.ruleset.live, "HEALTH", health.HEALTH)   # one recorder, whichever copy a test before re-imported
    state = health.HEALTH.read()
    status = cli._verified_lookups_text(_rules(lost))
    panel = lookup_status(lost, state)
    lines = " ".join(operator.render_lines(operator.operator_health(operator.HealthInputs(
        node_reachable=True, ruleset_age_s=1.0, sync_interval_s=60.0, rule_count=1,
        verified_lookup_problem=state.problem(), verified_lookup_store_answers=state.store_answers))))
    alarm = lookup_alarm.finding(state.reason, state.since, store_answers=state.store_answers)
    for said in (status, panel["text"], lines, alarm["evidence"]):
        assert PART_B in said, "the missing asset is named"
    for said in (status, panel["text"], panel["label"], lines, alarm["title"], alarm["advice"]):
        assert "PAUSED" not in said.upper() and "unchecked" not in said and "down" not in said.lower()
        assert "unavailable" not in said.lower() and "not being checked" not in said
    assert panel["state"] != "paused"


def test_an_empty_list_after_assets_were_listed_is_not_read_never_a_drop(verified):
    """BB-096: a node that denies the listing query (starting, the graph not yet held) answers with an
    empty list. With assets listed before, that is a read that failed: no alarm, the assets stay, and
    the next good list is compared with everything listed before."""
    from plugins.blackbox.ruleset.live import asset_listing, health
    from tests.plugins.test_blackbox_live_lookup import CG
    after = _refreshed(verified, GRAPHS, [])
    assert after.listing_problem == "" and after.assertion_graphs == verified.assertion_graphs
    assert "no longer in its list" not in health.HEALTH.read().problem()
    assert asset_listing.missing(CG) == frozenset(), "an unread list recorded a drop"
    assert PART_B in _refreshed(after, GRAPHS, [PART_A]).listing_problem, "the next list still compares with all"


def test_a_full_wipe_is_still_not_clean_after_the_next_refresh(verified, monkeypatch):
    """The node's own list is wiped with the rest: an empty list is not read (BB-096), so the assets stay,
    and every lookup finds them gone from the store."""
    after = _refreshed(verified, {}, [])
    assert after.assertion_graphs == verified.assertion_graphs, "an empty list replaced the verified scope"
    assert _ask_all(after, {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)
    again = _refreshed(live.VerifiedScope.from_json(after.to_json()), {}, [])      # saved, read back, refreshed again
    assert _ask_all(again, {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)


def test_after_a_restart_with_the_rule_cache_gone_a_wiped_store_is_not_clean(verified, monkeypatch):
    """The largest list has a file of its own in Blackbox's home."""
    after = _refreshed(None, {}, [])
    assert after.assertion_graphs == verified.assertion_graphs, "the assets come back from the record"
    assert _ask_all(after, {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)


def test_a_lost_list_raises_the_alarm_without_any_lookup(verified):
    from plugins.blackbox.ruleset.live import health
    for _ in range(health.DEGRADED_AFTER if hasattr(health, "DEGRADED_AFTER") else 3):
        _refreshed(verified, GRAPHS, [PART_A])
    assert "its store may have lost records" in health.HEALTH.read().problem()


def test_the_list_coming_back_ends_it(verified, monkeypatch):
    lost = _refreshed(verified, {}, [PART_A])
    assert lost.listing_problem
    back = _refreshed(_refreshed(lost, GRAPHS, ASSETS), GRAPHS, ASSETS)
    assert back.listing_problem == ""
    assert _ask_all(back, GRAPHS, monkeypatch) == (live.HIT, live.CLEAN)


def test_one_asset_gone_from_both_the_list_and_the_store_is_not_clean(verified, monkeypatch):
    """Review 2026-12-18: 275 of 565 gone read "clean" under the rule of half. Any known asset counts."""
    after = _refreshed(verified, {PART_A: GRAPHS[PART_A]}, [PART_A])
    assert PART_B in after.assertion_graphs and PART_B in after.listing_problem
    assert _ask_all(after, {PART_A: GRAPHS[PART_A]}, monkeypatch)[1] == live.COULD_NOT_TELL


def test_a_reading_of_nothing_pending_does_not_prove_a_drop(verified, monkeypatch):
    """Review of bc4754549d: assets deleted from the store with their `_meta` may never count as
    pending again, so the meter's next "pending 0" proved them gone with no approval."""
    import time as clock
    from plugins.blackbox.ruleset.live import first_load
    from tests.plugins.test_blackbox_live_lookup import CG
    left = {PART_A: GRAPHS[PART_A]}
    assert _refreshed(verified, left, [PART_A]).listing_problem
    for later in (1, 700, 1400):                                     # the meter, every ten minutes
        first_load.note(CG, pending=0, held=1, now=clock.time() + later)
    assert _refreshed(verified, left, [PART_A]).listing_problem, "proved by a reading, not by a sync"


def test_a_drop_is_proven_only_by_a_sync_that_started_after_it_was_seen(verified, monkeypatch):
    """Three new reconcile passes seen after the drop, each with the chain's size held: the third
    started after the drop was seen. A pass already seen, or one without the chain's size, counts
    for nothing, and a pass with something to fetch starts the count again."""
    from plugins.blackbox.ruleset.live import first_load
    from tests.plugins.test_blackbox_live_lookup import CG
    left = {PART_A: GRAPHS[PART_A]}
    first_load.note(CG, pending=0, held=2, pass_id="before", from_head=True)
    assert _refreshed(verified, left, [PART_A]).listing_problem

    def passes(*names, pending=0, from_head=True):
        for name in names:
            first_load.note(CG, pending=pending, held=1, pass_id=name, from_head=from_head)
    passes("before", "p1", "p1", "p2")                               # the same pass seen again is one pass
    passes("p3", from_head=False)                                    # no chain size: not a full sync
    assert _refreshed(verified, left, [PART_A]).listing_problem
    passes("p4", pending=3)                                          # something to fetch: count again
    passes("p5", "p6")
    assert _refreshed(verified, left, [PART_A]).listing_problem, "two passes: the first may have begun before"
    passes("p7")
    after = _refreshed(verified, left, [PART_A])
    assert after.listing_problem == "" and after.assertion_graphs == frozenset({PART_A})
    assert _ask_all(after, left, monkeypatch) == (live.HIT, live.CLEAN), "answered again, from the asset left"


def test_an_asset_the_node_still_lists_under_any_status_is_never_a_proven_drop(verified):
    """BB-097: after a node restart the Mac's node still listed 264 assets, without "confirmed" in its
    answer. A full sync then "proved" their drop and they left the verified scope although the node
    holds them. An asset the node still lists is never proven gone: not by full syncs, not by
    `blackbox accept-listing`; the alarm stays until it reads confirmed again."""
    from plugins.blackbox.ruleset.live import asset_listing, first_load
    from tests.plugins.test_blackbox_live_lookup import CG
    first_load.note(CG, pending=0, held=2, pass_id="before", from_head=True)
    assert _refreshed(verified, GRAPHS, [PART_A], listed=ASSETS).listing_problem
    for name in ("p1", "p2", "p3"):
        first_load.note(CG, pending=0, held=2, pass_id=name, from_head=True)
    after = _refreshed(verified, GRAPHS, [PART_A], listed=ASSETS)
    assert after.listing_problem and PART_B in after.assertion_graphs, "a full sync proved the drop of an asset still listed"
    asset_listing.accept_all()
    accepted = _refreshed(verified, GRAPHS, [PART_A], listed=ASSETS)
    assert accepted.listing_problem and PART_B in accepted.assertion_graphs, "accepted away while the node still lists it"
    assert PART_B in _refreshed(verified, GRAPHS, [PART_A], listed=[PART_A]).listing_problem, "its drop starts when it leaves"
    for name in ("p4", "p5", "p6"):
        first_load.note(CG, pending=0, held=1, pass_id=name, from_head=True)
    gone = _refreshed(verified, GRAPHS, [PART_A], listed=[PART_A])
    assert gone.listing_problem == "" and gone.assertion_graphs == frozenset({PART_A}), "once it left the list, full syncs prove it"


def _probe(verified):
    """A reviewer's probe (review of 43cb96bfff): X (PART_A) leaves the node's list, B (PART_B) stays listed
    unconfirmed, and a newer confirmed asset keeps the list from being empty (BB-096)."""
    from tests.plugins.test_blackbox_live_lookup import VM
    newer = f"{VM}999"
    return newer, _refreshed(verified, GRAPHS, [newer], listed=[newer, PART_B])


def test_a_gone_asset_is_proven_on_its_own_while_another_lingers_unconfirmed(verified):
    """One asset still listed unconfirmed never holds the rest hostage: X's drop is proven by full syncs
    as before, and only B stays alarmed."""
    from plugins.blackbox.ruleset.live import first_load
    from tests.plugins.test_blackbox_live_lookup import CG
    first_load.note(CG, pending=0, held=2, pass_id="before", from_head=True)
    newer, first = _probe(verified)
    assert PART_A in first.listing_problem and PART_B in first.listing_problem
    for name in ("p1", "p2", "p3"):
        first_load.note(CG, pending=0, held=2, pass_id=name, from_head=True)
    after = _refreshed(verified, GRAPHS, [newer], listed=[newer, PART_B])
    assert PART_A not in after.assertion_graphs, "X's drop was held hostage by B"
    assert PART_B in after.assertion_graphs and PART_B in after.listing_problem and PART_A not in after.listing_problem


def test_the_alarm_never_offers_to_accept_an_asset_the_node_still_lists(verified):
    from plugins.blackbox.ruleset.live import asset_listing
    only_b = _refreshed(verified, GRAPHS, [PART_A], listed=ASSETS).listing_problem
    assert PART_B in only_b and "still lists" in only_b and "unconfirmed" in only_b
    assert "the node usually re-confirms them after a full sync or a node restart; until it does, lookups could not tell" \
        in only_b, "the alarm promises a re-confirmation BB-097 can not guarantee"
    assert "accept-listing" not in only_b, "the alarm tells the person to accept what accepting can not take"
    _probe(verified)
    result = asset_listing.accept_all()
    assert (result.accepted, result.still_listed) == (1, 1), "X accepted, B not: the node still lists it"


def test_accept_listing_reports_what_it_accepted_and_what_the_node_still_lists(monkeypatch):
    import io
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from plugins.blackbox.approvals import accept_listing_command as command
    from plugins.blackbox.dashboard import verified_listing_routes
    from plugins.blackbox.ruleset.live import asset_listing
    monkeypatch.setattr(asset_listing, "accept_all", lambda: asset_listing.Acceptance(accepted=1, still_listed=1))
    app = FastAPI()
    verified_listing_routes.register(app)
    answer = TestClient(app).post(verified_listing_routes.ROUTE).json()   # no `with`: no start-up loops
    assert answer == {"accepted": 1, "still_listed": 1}
    from _fake_approvals import FakeChange, FakeOwner
    listed = sdk_records().ListingAccepted(**answer)
    tty = io.StringIO()
    assert command.accept_listing(tty, bb=FakeOwner(FakeChange(True, listed))) == 0
    said = tty.getvalue()
    assert "Accepted: 1 verified asset(s)" in said and "Not accepted: 1 asset the node still lists unconfirmed" in said
    nothing = io.StringIO()
    two = sdk_records().ListingAccepted(accepted=0, still_listed=2)
    assert command.accept_listing(nothing, bb=FakeOwner(FakeChange(True, two))) == 0
    assert nothing.getvalue().startswith("Not accepted: 2 assets the node still lists unconfirmed"), nothing.getvalue()
    assert "usually re-confirms" in nothing.getvalue()


def test_a_drop_the_person_accepts_is_believed_and_only_that_drop(verified, monkeypatch):
    """No node proof: `blackbox accept-listing` (approved) accepts exactly what is missing now."""
    from plugins.blackbox.ruleset.live import asset_listing
    assert "blackbox accept-listing" in _refreshed(verified, {PART_A: GRAPHS[PART_A]}, [PART_A]).listing_problem
    assert asset_listing.accept_all().accepted == 1
    after = _refreshed(verified, {PART_A: GRAPHS[PART_A]}, [PART_A])
    assert after.listing_problem == "" and after.assertion_graphs == frozenset({PART_A})
    assert _refreshed(after, {}, []).assertion_graphs == frozenset({PART_A}), "an empty list later is not read (BB-096)"


def test_a_record_from_before_with_only_a_count_still_catches_a_list_under_half(tmp_path, monkeypatch):
    import json
    from plugins.blackbox.ruleset.live import asset_listing
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    (tmp_path / asset_listing.LISTING_NAME).write_text(json.dumps({"g": 100}), encoding="utf-8")
    assert asset_listing.lost("g", [f"a{n}" for n in range(60)]) == ""
    assert asset_listing.lost("g", [f"a{n}" for n in range(59)]), "one of the 60 now known is gone"
    assert asset_listing.lost("other", ["x"]) == "", "each graph has its own record"


def test_on_a_first_install_with_nothing_listed_yet_a_lookup_is_not_ready(monkeypatch):
    """Review 2026-12-18 point 7: the first download is running and no asset is listed yet."""
    from plugins.blackbox.ruleset.live import first_load
    from tests.plugins.test_blackbox_live_lookup import CG
    first_load.mark_fresh(CG)
    rules = _rules(_refreshed(None, {}, []))
    answer = rules.dependency_rules([WATCHED])
    assert (answer.outcome, answer.reason) == (live.COULD_NOT_TELL, first_load.STILL_LOADING)


def test_a_refresh_with_a_lost_list_keeps_the_last_good_rules(verified):
    """The rules compiled from the assets (not looked up) must not shrink with the list either."""
    from plugins.blackbox.kernel import constants
    from plugins.blackbox.ruleset import fetching
    from tests.plugins.test_blackbox_live_lookup import CG
    lost = fetching.PartitionListing(graphs=frozenset(), confirmed=())
    assert fetching.fetch_tier(object(), CG, constants.VIEW_VERIFIABLE_MEMORY, listing=lost) is None


def test_with_no_store_to_ask_nothing_is_clean(verified, monkeypatch):
    """The read front is expected but can not be used: the scope has no endpoint."""
    from dataclasses import replace
    assert _ask_all(replace(verified, store_url=""), {}, monkeypatch) == (live.COULD_NOT_TELL, live.COULD_NOT_TELL)


def test_a_graph_whose_node_never_listed_an_asset_answers_as_before(monkeypatch):
    assert _ask_all(_refreshed(None, {}, []), {}, monkeypatch) == (live.CLEAN, live.CLEAN)


# ------------------------------------------------ a lookup that found something else

def test_a_hit_in_the_batch_does_not_make_the_rest_clean(monkeypatch):
    """One asset is left: its package is found, the emptied asset's package is not."""
    monkeypatch.setattr(presence, "WITNESS_SECONDS", 0.0)
    scope = _refreshed(_refreshed(None, GRAPHS, ASSETS), GRAPHS, ASSETS)
    batch = [("npm", "suppressed-pkg", "1.0.0"), WATCHED]
    assert len(live.VerifiedLookup(scope, _RealStore(GRAPHS)).dependencies(batch).rules) == 2
    answer = live.VerifiedLookup(scope, _RealStore({PART_B: GRAPHS[PART_B]})).dependencies(batch)
    assert answer.outcome == live.COULD_NOT_TELL and list(answer.rules) == ["npm:suppressed-pkg@1.0.0"], "the hit stands"


def test_another_version_of_the_same_package_does_not_make_this_one_clean(verified):
    """The store answers with rows for the package, none of them for the version asked."""
    answer = live.VerifiedLookup(verified, _RealStore({PART_A: GRAPHS[PART_A]})).dependencies([(*WATCHED[:2], "99.0.0")])
    assert answer.outcome == live.COULD_NOT_TELL


# ------------------------------------------------ the person's acceptance waits for their approval

def test_accepting_a_smaller_list_is_held_for_the_persons_approval():
    from plugins.blackbox import approvals
    from plugins.blackbox.approvals import weakening
    assert approvals.gated("/api/verified/accept-listing")
    assert approvals.reasons("/api/verified/accept-listing", {}, weakening.Current()) == [weakening.ACCEPT_LISTING_REASON]


def sdk_records():
    """The bundled engine SDK client's records (what the command reads)."""
    from plugins.blackbox.kernel import bundled_sdk
    return bundled_sdk.client().models


def test_the_command_sends_again_only_after_the_person_confirms(monkeypatch):
    import io
    from plugins.blackbox.approvals import accept_listing_command as command
    from _fake_approvals import FakeChange, FakeOwner
    three = sdk_records().ListingAccepted(accepted=3)
    tty = io.StringIO()
    held = FakeChange(False, three)
    assert command.accept_listing(tty, bb=FakeOwner(held), confirm=lambda _bb, _tty: 1) == 1 and not held.waited
    held = FakeChange(False, three)
    def confirmed(bb, _tty):
        bb.approvals.asked.append(("confirm", "abc123"))   # the person confirmed this held change
        return 0
    assert command.accept_listing(tty, bb=FakeOwner(held), confirm=confirmed) == 0 and held.waited
    said_no = FakeChange(False, three)   # approve() answers 0 for a "no" too: the engine's state decides
    assert command.accept_listing(tty, bb=FakeOwner(said_no), confirm=lambda _bb, _tty: 0) == 1 and not said_no.waited
    assert "3 verified asset(s)" in tty.getvalue()
