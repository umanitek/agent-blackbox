"""A package the verified graph has no row for is not "clean" while the graph's first download
is still running (BB-012).

A fresh 4 GB Linux machine was still downloading the graph after hours; the copy it held had no
row yet for a known-malicious npm package, the live lookup read that as clean, and the install
passed with no finding. Whoever watches the node (the dashboard's sync meter) now records that
the first download is unfinished, and the lookup answers "could not tell" on that evidence — the
same MEDIUM ``package-unchecked`` finding and Block-mode hold as a store that did not answer
(FIX-0619). Once a pass comes back with nothing left, the graph is loaded for good.

A store restart reads low once; only two readings in a row under half demote "loaded" (review
finding 11).

An indicator (a domain, an address) follows the same rule: no row in a copy still arriving, or before any refresh
built a scope, is could-not-tell, never clean; what `blackbox lookup` and v1's threats.lookup read
(``ruleset.lookup_value``) says so (BB-PENDING-702925, red on 9adbfda39f).
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from plugins.blackbox import detection, ruleset
from plugins.blackbox.sync import meter as the_meter
from plugins.blackbox.guard import hooks as guard_hooks
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import constants, store
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.ruleset import Ruleset
from plugins.blackbox.ruleset.live import first_load
from plugins.blackbox.ruleset.live.lookup import CLEAN, HIT, LookupAnswer
from plugins.blackbox.shields.files.sandbox.permissions import grants, requests
from plugins.blackbox.sync.progress import RecoveryBacklog

GRAPH = "did:dkg:otp/0xverified/1"
INSTALL = {"command": "npm install flatmap-stream@0.1.1"}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


def _answering(monkeypatch, answer: LookupAnswer) -> Ruleset:
    """A ruleset whose store answers *answer* (a scope is built and the store is up)."""
    rules = Ruleset(context_graph_id=GRAPH)
    monkeypatch.setattr(Ruleset, "live_lookup", lambda self: SimpleNamespace(dependencies=lambda candidates: answer))
    return rules


def _unchecked(findings) -> list:
    return [f for f in findings if f.matched == constants.UNCHECKED_PACKAGE]


def test_no_row_in_a_graph_still_downloading_is_not_checked_and_a_loaded_graph_is_clean(home, monkeypatch):
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))
    assert _unchecked(detection.detect_dependency("terminal", INSTALL, rules)) == []      # nobody said it is loading
    first_load.note(GRAPH, pending=212, held=353)
    [found] = _unchecked(detection.detect_dependency("terminal", INSTALL, rules))
    assert found.severity == "medium" and "still downloading" in found.title and "flatmap-stream" in found.evidence
    first_load.note(GRAPH, pending=0, held=565)
    assert _unchecked(detection.detect_dependency("terminal", INSTALL, rules)) == []      # the whole graph answered


def test_block_mode_refuses_the_reported_install_at_32_of_2815_assets_and_allows_it_once_loaded(home, monkeypatch):
    """BB-012 end to end, with the report's own numbers (Mac VM, 2026-12-03, ~20 min after setup:
    the node held 32 of the graph's 2,815 assets and had no row yet for flatmap-stream; Claude Code's
    ``npm install flatmap-stream@0.1.1`` was ALLOWED in Block mode). The meter's note for that
    reading reaches the hook's verdict: refused until the person allows it. Once the node holds the
    whole graph the same no-row answer is clean and nothing is held."""
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))          # a scope is built; the store has no row
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: rules)
    requests.reset()
    grants.reset()
    try:
        first_load.note(GRAPH, pending=2815 - 32, held=32)             # what the meter saw then
        loading = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
        assert loading["decision"] == "block", loading
        assert any(row["matched"] == constants.UNCHECKED_PACKAGE for row in loading["findings"])

        first_load.note(GRAPH, pending=0, held=2815)                   # the whole graph is held
        loaded = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
        assert loaded["decision"] != "block", loaded
    finally:
        requests.reset()
        grants.reset()


def test_a_hit_found_while_downloading_still_stands(home, monkeypatch):
    key = "npm:flatmap-stream@0.1.1"
    rule = {"identifier": "dep:npm:flatmap-stream@0.1.1", "severity": "critical", "source": "public", "title": "malicious"}
    rules = _answering(monkeypatch, LookupAnswer({key: rule}, HIT))
    first_load.note(GRAPH, pending=212, held=353)
    answer = rules.dependency_rules([("npm", "flatmap-stream", "0.1.1")])
    assert not answer.known and answer.rules == {key: rule}


def test_loaded_is_for_good_and_loading_holds_until_a_completion_is_recorded(home):
    assert not first_load.still_loading(GRAPH)                                    # no record: as before
    assert first_load.note(GRAPH, pending=None, held=10) == ""                    # unknown writes nothing
    assert first_load.note(GRAPH, pending=0, held=0) == ""                        # the node has not looked yet
    assert first_load.note(GRAPH, pending=40, held=10, now=1_000.0) == first_load.LOADING
    assert first_load.still_loading(GRAPH, now=1_000.0 + first_load.FRESH_SECONDS - 1)
    assert first_load.still_loading(GRAPH, now=1_000.0 + first_load.FRESH_SECONDS + 1), (
        "nobody watching any more is not done (LES-159): the watcher stopped, the download did not finish")
    assert not first_load.still_loading("did:dkg:another/graph", now=1_001.0)
    assert first_load.note(GRAPH, pending=0, held=50, now=2_000.0) == first_load.LOADED
    assert first_load.note(GRAPH, pending=3, held=50, now=2_100.0) == first_load.LOADED      # an update, not a first download
    assert not first_load.still_loading(GRAPH, now=2_100.0)


def test_a_record_that_is_not_ours_to_trust_reads_as_no_record(home):
    (home / first_load.NOTE_NAME).write_text(json.dumps({"graph": GRAPH, "state": "loading", "at": "soon"}), encoding="utf-8")
    assert not first_load.still_loading(GRAPH)
    (home / first_load.NOTE_NAME).write_text("not json", encoding="utf-8")
    assert not first_load.still_loading(GRAPH)
    assert first_load.note(GRAPH, pending=5, held=1) == first_load.LOADING and first_load.still_loading(GRAPH)


def test_the_sync_meter_records_what_it_sees(home, monkeypatch):
    totals = ruleset.DownloadTotals(assets=353, triples=9_000_000)
    monkeypatch.setattr(ruleset, "verified_download_totals", lambda client, cg, timeout=None: totals)
    monkeypatch.setattr(ruleset, "verified_progress", lambda cg: None)
    monkeypatch.setattr(the_meter, "read_recovery_backlog",
                        lambda dkg_home, cg: RecoveryBacklog(pending=212, logged_at="2026-12-04 01:00:00", head=565))
    cfg = SimpleNamespace(context_graph_id=GRAPH, dkg_url="http://127.0.0.1:9320", dkg_home=str(home))
    the_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=0)
    assert first_load.still_loading(GRAPH)
    monkeypatch.setattr(the_meter, "read_recovery_backlog",
                        lambda dkg_home, cg: RecoveryBacklog(pending=0, logged_at="2026-12-04 09:00:00", head=353))
    the_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=0)
    assert not first_load.still_loading(GRAPH)


# -- BB-020: before the node has said what it still has to fetch ------------------------------------


def _block_mode(monkeypatch, rules) -> None:
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: rules)
    requests.reset()
    grants.reset()


def _meter_cannot_tell(home, monkeypatch, held: int):
    """The dashboard's meter reading a node whose log has not stated its backlog yet (sync "unknown"),
    with a scope built and the store answering."""
    totals = ruleset.DownloadTotals(assets=held, triples=held * 3000)
    monkeypatch.setattr(ruleset, "verified_download_totals", lambda client, cg, timeout=None: totals)
    monkeypatch.setattr(ruleset, "verified_progress", lambda cg: None)
    monkeypatch.setattr(the_meter, "read_recovery_backlog", lambda dkg_home, cg: None)
    monkeypatch.setattr(ruleset, "peek", lambda cfg=None: SimpleNamespace(verified_scope=SimpleNamespace(ready=True, fallback="off")))
    cfg = SimpleNamespace(context_graph_id=GRAPH, dkg_url="http://127.0.0.1:9320", dkg_home=str(home))
    return the_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=5000)


def test_a_fresh_install_refuses_the_package_while_sync_reads_unknown_and_never_says_live(home, monkeypatch):
    """Bench round 5 (2026-12-11): fresh install, Block mode, flatmap-stream@0.1.1 every 15 s — it got
    through 135 s after node start with 25 of ~2,815 assets in, sync "unknown" (no backlog logged yet),
    lookups "live" with 5,000 rules. The installer's mark holds it, the meter's unknown keeps it, and
    the status says the first download is not complete."""
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))
    _block_mode(monkeypatch, rules)
    try:
        assert first_load.mark_fresh(GRAPH) == first_load.LOADING                 # the installer, node set up from nothing
        meter = _meter_cannot_tell(home, monkeypatch, held=25)
        assert meter.lookups["state"] == "loading" and "live" not in meter.lookups["label"].lower(), meter.lookups
        verdict = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
        assert verdict["decision"] == "block", verdict
        assert any(row["matched"] == constants.UNCHECKED_PACKAGE for row in verdict["findings"])
    finally:
        requests.reset()
        grants.reset()


def test_a_machine_that_loaded_once_is_judged_normally_while_sync_reads_unknown(home, monkeypatch):
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))
    _block_mode(monkeypatch, rules)
    try:
        (home / "auth.token").write_text("this-node\n", encoding="utf-8")     # the meter's dkg_home is *home*
        node = store.node_identity(home)
        assert first_load.note(GRAPH, pending=0, held=2815, node=node) == first_load.LOADED
        assert first_load.mark_fresh(GRAPH, node=node) == first_load.LOADED      # never over loaded on this node
        meter = _meter_cannot_tell(home, monkeypatch, held=2815)
        assert meter.lookups["state"] == "live" and not first_load.still_loading(GRAPH)
        assert guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")["decision"] != "block"
    finally:
        requests.reset()
        grants.reset()


def test_the_fresh_mark_holds_unwatched_and_unknown_until_a_completion_is_recorded(home):
    """The review's residual on BB-PENDING-702925: a loading note older than an hour stopped counting, so a watcher that
    stopped mid-download let every lookup read "not listed" an hour later though nothing finished. Only a recorded
    completion ends a first load: the watcher seeing nothing left, or the sync's own finished record."""
    start = 1_000.0
    first_load.mark_fresh(GRAPH, now=start)
    assert first_load.still_loading(GRAPH, now=start + first_load.FRESH_SECONDS + 1)          # nobody watching: held
    for at in (start + first_load.REWRITE_SECONDS, start + first_load.UNKNOWN_HOLD_SECONDS + first_load.REWRITE_SECONDS):
        first_load.note(GRAPH, pending=None, held=25, now=at)                                  # the backlog unknown
    assert first_load.still_loading(GRAPH, now=start + 2 * first_load.UNKNOWN_HOLD_SECONDS)   # unknown is never done


def test_the_syncs_own_finished_record_ends_a_first_load_and_an_unfinished_one_never_does(home):
    from plugins.blackbox.sync import state as sync_state
    first_load.note(GRAPH, pending=2_739, held=76)
    sync_state.write("partial", context_graph_id=GRAPH, assets=2_815, committed=76)
    sync_state.write("done", context_graph_id=GRAPH, assets=2_815, committed=2_000)            # counts say: not all
    assert first_load.still_loading(GRAPH), "a done record holding 2,000 of 2,815 is no completed download"
    sync_state.write("done", context_graph_id=GRAPH, assets=2_815, committed=2_815)
    assert not first_load.still_loading(GRAPH), "the sync's own completion ends the first load"


def test_an_install_that_already_finished_a_sync_is_released_on_the_meters_next_beat(home, monkeypatch):
    """An install from before this rule: its loading note went stale and its sync finished since, before the sync
    recorded completions. The meter's beat reads the sync's last finished record (the catch-up route's, which has no
    asset counts and says "complete") and records the completion."""
    import json as _json
    from plugins.blackbox.sync import state as sync_state
    first_load.note(GRAPH, pending=40, held=10, now=1_000.0)
    (home / "authoritative-sync.json").write_text(_json.dumps(
        {"status": "done", "phase": "complete", "context_graph_id": GRAPH, "updated_at": 5_000.0, "finished_at": 5_000.0, "pid": 1}),
        encoding="utf-8")
    assert sync_state.finished_at(sync_state.read_for_graph(GRAPH)) == 5_000.0
    assert first_load.still_loading(GRAPH, now=9_000.0)
    totals = ruleset.DownloadTotals(assets=565, triples=9_000_000)
    monkeypatch.setattr(ruleset, "verified_download_totals", lambda client, cg, timeout=None: totals)
    monkeypatch.setattr(ruleset, "verified_progress", lambda cg: None)
    monkeypatch.setattr(the_meter, "read_recovery_backlog", lambda dkg_home, cg: None)   # the node says nothing
    cfg = SimpleNamespace(context_graph_id=GRAPH, dkg_url="http://127.0.0.1:9320", dkg_home=str(home))
    the_meter.read_sync_meter(cfg, node_reachable=True, verified_rules=0)
    assert not first_load.still_loading(GRAPH), "a sync that finished after the note began is a recorded completion"


def test_status_says_the_first_download_is_not_complete_instead_of_live(home, monkeypatch):
    from plugins.blackbox import cli

    ready = SimpleNamespace(ready=True, fallback="off", store_url="http://127.0.0.1:7878", assertion_graphs=("a",) * 25)
    healthy = SimpleNamespace(degraded=False)
    assert the_meter.lookup_status(ready, healthy)["state"] == "live"
    loading = the_meter.lookup_status(ready, healthy, loading=True)
    assert loading["state"] == "loading" and "not complete" in loading["text"]
    first_load.mark_fresh(GRAPH)
    line = cli._verified_lookups_text(SimpleNamespace(verified_scope=ready, context_graph_id=GRAPH))
    assert line.startswith("NOT live yet") and "first download not complete" in line, line


# -- "loaded" belongs to the node and store it was proven on ----------------------------------------


def test_a_reinstalled_node_is_loading_again_though_the_old_note_says_loaded(home, monkeypatch):
    """A reinstall that wiped the node but kept Blackbox's home: the old "loaded" was proven on the
    node before (another identity); the installer's fresh mark wins, and Block mode holds again."""
    rules = _answering(monkeypatch, LookupAnswer({}, CLEAN))
    _block_mode(monkeypatch, rules)
    try:
        assert first_load.note(GRAPH, pending=0, held=2815, node="node-before") == first_load.LOADED
        assert first_load.mark_fresh(GRAPH, node="node-before") == first_load.LOADED     # the same node: kept
        assert first_load.mark_fresh(GRAPH, node="node-after") == first_load.LOADING     # a new node: loading again
        verdict = guard_hooks.tool_call_verdict("Bash", INSTALL, cwd="/tmp", agent="claude-code")
        assert verdict["decision"] == "block", verdict
    finally:
        requests.reset()
        grants.reset()


def test_a_wiped_store_on_the_same_node_reads_loading_again_and_an_upgrade_keeps_loaded(home):
    first_load.note(GRAPH, pending=0, held=2815, node="node-a", now=1_000.0)
    assert first_load.note(GRAPH, pending=None, held=2790, node="node-a", now=2_000.0) == first_load.LOADED   # an ordinary day
    # `blackbox sync --rebuild-store` (or a store wiped by hand): the node starts empty, the count
    # falls and stays low — the second low reading in a row is a first load again.
    assert first_load.note(GRAPH, pending=None, held=12, node="node-a", now=3_000.0) == first_load.LOADED
    assert first_load.note(GRAPH, pending=None, held=14, node="node-a", now=3_060.0) == first_load.LOADING
    assert first_load.still_loading(GRAPH, now=3_060.0)
    # A record written before notes named their node: adopted, never held.
    (home / first_load.NOTE_NAME).write_text(json.dumps({"graph": GRAPH, "state": "loaded", "at": 1.0}), encoding="utf-8")
    assert first_load.note(GRAPH, pending=None, held=2815, node="node-a", now=4_000.0) == first_load.LOADED
    assert first_load.note(GRAPH, pending=None, held=2815, node="node-b", now=5_000.0) == first_load.LOADING


def test_the_node_identity_is_its_token_and_changes_with_a_new_node(tmp_path):
    from plugins.blackbox.kernel.store import node_identity

    assert node_identity(tmp_path) == ""                                   # not set up: no identity
    (tmp_path / "auth.token").write_text("first-node-token\n", encoding="utf-8")
    first = node_identity(tmp_path)
    assert first and "first-node-token" not in first and node_identity(tmp_path) == first
    (tmp_path / "auth.token").write_text("second-node-token\n", encoding="utf-8")
    assert node_identity(tmp_path) not in ("", first)


def test_the_sync_meter_names_the_node_it_read(home, monkeypatch):
    (home / "auth.token").write_text("node-token\n", encoding="utf-8")
    first_load.note(GRAPH, pending=0, held=2815, node="an-older-node")
    _meter_cannot_tell(home, monkeypatch, held=2815)                       # dkg_home is *home* here
    assert first_load.still_loading(GRAPH)


def test_one_low_reading_after_a_store_restart_keeps_loaded_and_two_in_a_row_demote(home):
    """Review finding 11: a store restart reads low ONCE while the node reopens it; that one reading
    demoted "loaded" and held every package in Block mode for up to a day. One low reading keeps
    "loaded", a good reading ends the run, and only two low readings in a row demote."""
    first_load.note(GRAPH, pending=0, held=2815, node="node-a", now=1_000.0)
    # the restart: one reading under half, then the store is back
    assert first_load.note(GRAPH, pending=None, held=0, node="node-a", now=2_000.0) == first_load.LOADED
    assert not first_load.still_loading(GRAPH, now=2_000.0)
    assert first_load.note(GRAPH, pending=None, held=2815, node="node-a", now=2_060.0) == first_load.LOADED
    # another lone low reading later is a new run of one, not the second of the first
    assert first_load.note(GRAPH, pending=None, held=100, node="node-a", now=3_000.0) == first_load.LOADED
    assert not first_load.still_loading(GRAPH, now=3_000.0)
    # a wiped store stays low: the second low reading in a row is a first load again
    assert first_load.note(GRAPH, pending=40, held=120, node="node-a", now=3_060.0) == first_load.LOADING
    assert first_load.still_loading(GRAPH, now=3_060.0)


def test_another_node_still_demotes_loaded_on_its_first_reading(home):
    first_load.note(GRAPH, pending=0, held=2815, node="node-a", now=1_000.0)
    first_load.note(GRAPH, pending=None, held=10, node="node-a", now=2_000.0)    # one low reading on record
    assert first_load.note(GRAPH, pending=None, held=2815, node="node-b", now=2_060.0) == first_load.LOADING


# -- indicators follow the same rule as packages (BB-PENDING-702925) -------------------------------------------
def _answering_iocs(monkeypatch, answer: LookupAnswer) -> Ruleset:
    """A ruleset whose store answers *answer* for indicators (a scope is built and the store is up)."""
    rules = Ruleset(context_graph_id=GRAPH)
    monkeypatch.setattr(Ruleset, "live_lookup", lambda self: SimpleNamespace(iocs=lambda identifiers: answer,
                                                                             packages=lambda packages: answer))
    return rules


def test_no_row_for_an_indicator_in_a_graph_still_downloading_could_not_tell_and_a_loaded_graph_is_clean(home, monkeypatch):
    """Linux round on 1.10.0: at 76 of 2,815 assets `blackbox lookup noblox.js-proxy` (read as a domain) answered
    "not listed", exit 0, while the hook blocked the package as verified. A copy still arriving has not checked a
    value (LES-159): an indicator lookup with no row is could-not-tell, as a package's is (BB-012)."""
    rules = _answering_iocs(monkeypatch, LookupAnswer({}, CLEAN))
    identifier = "ioc:domain:noblox.js-proxy"
    first_load.note(GRAPH, pending=2_739, held=76)
    answer = rules.ioc_rules([identifier])
    assert not answer.known and answer.reason == first_load.STILL_LOADING
    first_load.note(GRAPH, pending=0, held=2_815)
    assert rules.ioc_rules([identifier]).known, "the whole graph answered: clean"


def test_an_indicator_hit_found_while_downloading_still_stands(home, monkeypatch):
    identifier = "ioc:domain:evil.example"
    rule = {"identifier": identifier, "severity": "high", "source": "public", "name": "C2"}
    rules = _answering_iocs(monkeypatch, LookupAnswer({identifier: rule}, HIT))
    first_load.note(GRAPH, pending=2_739, held=76)
    answer = rules.ioc_rules([identifier])
    assert not answer.known and answer.rules == {identifier: rule}


def test_an_indicator_before_any_refresh_built_a_scope_could_not_tell(home):
    """A verified graph is configured and nothing was read yet: no answer is clean (as for packages, NOT_LOADED)."""
    answer = Ruleset(context_graph_id=GRAPH).ioc_rules(["ioc:domain:evil.example"])
    assert not answer.known


def test_the_engines_value_lookup_says_could_not_tell_while_the_graph_is_still_downloading(home, monkeypatch):
    """What `blackbox lookup` and v1's threats.lookup read (ruleset.lookup_value): could-not-tell, never "not listed"."""
    rules = _answering_iocs(monkeypatch, LookupAnswer({}, CLEAN))
    monkeypatch.setattr(ruleset, "get", lambda config=None: rules)
    first_load.note(GRAPH, pending=2_739, held=76)
    assert ruleset.lookup_value("noblox.js-proxy").outcome == ruleset.live.COULD_NOT_TELL
    first_load.note(GRAPH, pending=0, held=2_815)
    assert ruleset.lookup_value("noblox.js-proxy").outcome == ruleset.live.CLEAN
