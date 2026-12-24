"""Refine R16 — the community pulse re-applies the community tier between refreshes (KI-202)."""

from __future__ import annotations

import threading
import time

import pytest

from _community_rows import GRAPH, NETWORK, Reporter, signed_row
from plugins.blackbox import community, ruleset
from plugins.blackbox.community import pulse as pulse_module
from plugins.blackbox.kernel.config import BlackboxConfig
from plugins.blackbox.ruleset import community_tier, compiler, refresh_cycle
from plugins.blackbox.ruleset import pulse_beat
from _blackbox_fakes import dkg_client_fake
from tests.waiting import wait_until

VM_GRAPH = GRAPH   # one graph (2026-10-16): the community lives in the verified graph's shared memory
THREAT = "ioc:domain:fresh.example"


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    community.PULSE.reset()
    monkeypatch.setattr(refresh_cycle, "_memory", refresh_cycle._new_memory())
    monkeypatch.setattr(community_tier.community, "ensure_community_subscription", lambda client, cfg: None)
    yield
    # Isolation, not a check: a beat still running (or a test's stub that never clears the
    # flag, as the wedged-beat test's does) would refuse the next test's first pulse().
    _beat_finished(strict=False)
    # A beat slower than the wait (a loaded machine: one took over 5 s in a 27-minute suite run,
    # 2026-11-08) would still hold the flag; clear it so the next test starts from a clean state.
    with pulse_beat._pulsing_lock:
        pulse_beat._pulsing = False
    with pulse_beat._pulsing_lock:
        pulse_beat._pulsing = False
    community.PULSE.reset()


def _beat_finished(timeout: float = 5.0, *, strict: bool = True) -> None:
    """Wait until no background beat is running. pulse() refuses to start while one is
    (`_pulsing`), and the beat clears that flag only AFTER the tier it applied is visible —
    so a test that waits for the tier alone and beats again races the flag (CI flake,
    run 39003401988). ``strict`` asserts the beat finished; the fixture passes False."""
    deadline = time.monotonic() + timeout
    while pulse_beat._pulsing and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not (strict and pulse_beat._pulsing), "the community beat did not finish"


class _Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class _Graph:
    """A community graph whose report rows can grow between probes."""

    def status(self):
        return {"networkId": NETWORK}

    def context_graphs(self):
        return [{"id": GRAPH, "subscribed": True, "synced": True}]

    def __init__(self, reports=(), disputes=(), statements=()):
        self.reports = list(reports)
        self.disputes = list(disputes)
        self.statements = list(statements)                         # curator statements in shared memory (R3-attest)
        self.probes = 0
        self.reads = 0                                             # report-page reads (the costly part)

    def query(self, sparql, cg_id, view=None, on_error=None, **kw):
        if "GROUP BY ?t" in sparql:                                 # the grouped fingerprint
            self.probes += 1
            rows = []
            for kind, items in (("ThreatReport", self.reports), ("FalsePositive", self.disputes),
                                ("CuratorStatement", self.statements)):
                if items:
                    rows.append({"t": f"http://umanitek.ai/ontology/guardian/{kind}", "n": str(len(items)),
                                 "last": max(r["r"] for r in items)})
            return rows
        if "g:FalsePositive" in sparql:
            served, self.disputes = list(self.disputes), self.disputes
            return served if not kw.get("_served") else []
        if "g:ThreatReport" in sparql and "?identifier" in sparql:
            self.reads += 1
            served, self.reports = list(self.reports), self.reports    # the pager stops on a short page
            return served if not kw.get("_served") else []
        return []


# ------------------------------------------------------------------ the probe


def test_the_fingerprint_is_count_and_newest_subject_and_fails_open():
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    fp = pulse_module.fingerprint(graph, BlackboxConfig(context_graph_id=GRAPH))
    assert fp.startswith("ThreatReport=1:urn:guardian:report:")
    assert pulse_module.fingerprint(graph, BlackboxConfig(context_graph_id="")) is None

    class _Down(_Graph):
        def query(self, *a, **kw):
            return kw.get("on_error")
    assert pulse_module.fingerprint(_Down(), BlackboxConfig(context_graph_id=GRAPH)) is None


def test_the_first_probe_is_a_baseline_and_only_a_different_graph_counts_as_changed():
    clock = _Clock()
    pulse = pulse_module.CommunityPulse(clock=clock)
    cfg = BlackboxConfig(context_graph_id=GRAPH)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    assert pulse.due(20) and not pulse.due(20)               # one slot per interval
    assert pulse.changed(graph, cfg) is False                 # baseline
    assert pulse.changed(graph, cfg) is False                 # same graph
    graph.reports.append(signed_row("ioc:domain:second.example", Reporter("0xb")))
    assert pulse.changed(graph, cfg) is True                  # a new report arrived
    assert pulse.changed(graph, cfg) is False                 # and is now the baseline
    clock.now += 20
    assert pulse.due(20) and not pulse.due(0)                 # 0 = off


def test_a_new_dispute_changes_the_fingerprint_too():
    """Bench finding 2026-10-02: statements arrived only on the full refresh — the grouped probe counts them."""
    from _community_rows import signed_dispute_row
    pulse = pulse_module.CommunityPulse(clock=_Clock())
    cfg = BlackboxConfig(context_graph_id=GRAPH)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    assert pulse.changed(graph, cfg) is False and pulse.report_count == 1
    graph.disputes.append(signed_dispute_row(THREAT, Reporter("0xb")))
    assert pulse.changed(graph, cfg) is True and pulse.report_count == 1   # a dispute, not a report
    assert pulse_module.fingerprint(graph, cfg).startswith("FalsePositive=1:")


def test_a_failed_probe_never_reports_a_change():
    pulse = pulse_module.CommunityPulse(clock=_Clock())
    cfg = BlackboxConfig(context_graph_id=GRAPH)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    assert pulse.changed(graph, cfg) is False

    class _Flaky(_Graph):
        def query(self, *a, **kw):
            return kw.get("on_error")
    assert pulse.changed(_Flaky(), cfg) is False
    graph.reports.append(signed_row("ioc:domain:second.example", Reporter("0xb")))
    assert pulse.changed(graph, cfg) is True                  # the baseline survived the failed probe


# ------------------------------------------------------------------ in the ruleset


def test_a_changed_graph_re_applies_the_community_tier_and_writes_it_through(monkeypatch):
    """The whole beat: probe → changed → reapply onto the cached generation → disk + memory."""
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH, community_poll_interval=20)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    monkeypatch.setattr(pulse_beat, "DkgClient", dkg_client_fake(lambda *a, **k: graph))
    rs = compiler.Ruleset(context_graph_id=VM_GRAPH)
    rs.synced_at = time.time()
    refresh_cycle._memory.store(rs)
    community.PULSE.changed(graph, cfg)                       # baseline, as a full refresh would leave it
    graph.reports.append(signed_row("ioc:domain:second.example", Reporter("0xb")))
    assert pulse_beat.pulse(cfg) is True
    for _ in range(100):                                      # the beat runs in a background thread
        if THREAT in refresh_cycle.peek(cfg).community:
            break
        time.sleep(0.05)
    applied = refresh_cycle.peek(cfg).community
    assert THREAT in applied and "ioc:domain:second.example" in applied
    assert pulse_beat.pulse(cfg) is False                  # the interval has not passed


def test_a_process_that_starts_with_an_empty_tier_applies_the_reports_already_there(monkeypatch):
    """Bench finding 2026-10-02: B's dashboard baselined on A's report and never applied it — the
    first full refresh was an hour away. The first probe now applies when the cached tier is empty."""
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH, community_poll_interval=20)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])          # the report is ALREADY there
    monkeypatch.setattr(pulse_beat, "DkgClient", dkg_client_fake(lambda *a, **k: graph))
    rs = compiler.Ruleset(context_graph_id=VM_GRAPH)
    rs.synced_at = time.time()
    refresh_cycle._memory.store(rs)                                   # no community tier yet
    assert pulse_beat.pulse(cfg) is True                              # first beat = baseline probe
    wait_until(lambda: THREAT in refresh_cycle.peek(cfg).community, timeout=5.0, what="the report already there applied")
    assert refresh_cycle.peek(cfg).community_fingerprint == pulse_module.fingerprint(graph, cfg)   # KI-208: travels with the tier
    # KI-208: a NEW process (no probe yet) whose cached tier was applied at a different
    # fingerprint applies the change on its first beat instead of baselining blind …
    _beat_finished()
    community.PULSE.reset()
    graph.reports.append(signed_row("ioc:domain:other.example", Reporter("0xb")))
    community.PULSE._last_probe = 0.0
    assert pulse_beat.pulse(cfg) is True
    wait_until(lambda: "ioc:domain:other.example" in refresh_cycle.peek(cfg).community, timeout=5.0,
               what="the change applied on the new process's first beat")
    # … and a new process whose cached tier matches the graph does not re-read it. WHY _beat_finished first: the
    # beat clears its running flag only AFTER its tier is visible, so a beat started on seeing the tier alone was
    # refused (pulse() is False) whenever the last one had not yet let go (BB-PENDING-8b0a60, the bench flake).
    _beat_finished()
    reads_before, probes_before = graph.reads, graph.probes
    community.PULSE.reset()
    community.PULSE._last_probe = 0.0
    assert pulse_beat.pulse(cfg) is True
    _beat_finished()
    assert graph.probes == probes_before + 1 and graph.reads == reads_before   # the probe only, no report read


def test_a_new_process_compares_its_first_probe_against_the_applied_fingerprint():
    """KI-208 (pure): the cached tier's fingerprint is the baseline for a process with no probe yet."""
    cfg = BlackboxConfig(context_graph_id=GRAPH)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    current = pulse_module.fingerprint(graph, cfg)
    stale = pulse_module.CommunityPulse(clock=_Clock())
    assert stale.changed(graph, cfg, applied="ThreatReport=0:") is True and stale.baselined_now is False
    fresh = pulse_module.CommunityPulse(clock=_Clock())
    assert fresh.changed(graph, cfg, applied=current) is False and fresh.baselined_now is False
    assert fresh.last_fingerprint == current
    blind = pulse_module.CommunityPulse(clock=_Clock())
    assert blind.changed(graph, cfg, applied="") is False and blind.baselined_now is True   # no cache: baseline as before


def test_a_wedged_beat_does_not_stall_the_pulse_forever(monkeypatch):
    """A node call that never returns must not disable the pulse for the life of the process."""
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH, community_poll_interval=20)
    monkeypatch.setattr(pulse_beat, "_pulsing", True)
    monkeypatch.setattr(pulse_beat, "_pulsing_since", time.time())
    assert pulse_beat.pulse(cfg) is False                           # a live beat is respected
    community.PULSE.reset()                                         # re-arm: this process AND the machine stamp
    monkeypatch.setattr(pulse_beat, "_pulsing_since", time.time() - pulse_beat.STUCK_BEAT_SECONDS - 1)
    started = threading.Event()
    monkeypatch.setattr(pulse_beat, "_background_pulse", lambda config: started.set())
    assert pulse_beat.pulse(cfg) is True                            # a wedged one is replaced
    assert started.wait(2)


def test_the_pulse_is_off_without_a_graph_or_with_interval_zero(monkeypatch):
    called = []
    monkeypatch.setattr(pulse_beat, "DkgClient", dkg_client_fake(lambda *a, **k: called.append(1)))
    assert pulse_beat.pulse(BlackboxConfig(context_graph_id="", community_poll_interval=20)) is False
    assert pulse_beat.pulse(BlackboxConfig(context_graph_id=GRAPH, community_poll_interval=0)) is False
    assert called == []


def test_the_pulse_retries_refused_shares_on_its_beat(monkeypatch, tmp_path):
    from plugins.blackbox.community import share_retry
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH, community_poll_interval=20)
    drained = threading.Event()
    monkeypatch.setattr(pulse_beat, "DkgClient", dkg_client_fake(lambda *a, **k: _Graph()))
    monkeypatch.setattr(community, "retry_due_shares", lambda client, cfg, queue=None: drained.set() or 0)
    assert pulse_beat.pulse(cfg) is True
    assert drained.wait(5)


def test_get_runs_the_pulse_instead_of_a_refresh_when_the_cache_is_fresh(monkeypatch):
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH, community_poll_interval=20, sync_interval=3600)
    rs = compiler.Ruleset(context_graph_id=VM_GRAPH)
    rs.synced_at = time.time()
    refresh_cycle._memory.store(rs)
    pulses = []
    monkeypatch.setattr(pulse_beat, "pulse", lambda config=None: pulses.append(config) or False)
    assert ruleset.get(cfg) is rs
    assert pulses == [cfg]


def test_a_curator_statement_in_shared_memory_changes_the_fingerprint_too():
    """R3-attest: an attestation must reach readers on the pulse, not an hour later."""
    pulse = pulse_module.CommunityPulse(clock=_Clock())
    cfg = BlackboxConfig(context_graph_id=GRAPH)
    graph = _Graph([signed_row(THREAT, Reporter("0xa"))])
    assert pulse.changed(graph, cfg) is False
    graph.statements.append({"r": "urn:guardian:curator:stage-attestation:abc:1"})
    assert pulse.changed(graph, cfg) is True and pulse.report_count == 1
    assert "CuratorStatement=1:" in pulse_module.fingerprint(graph, cfg)


def test_the_beat_runs_membership_so_a_fresh_node_subscribes_without_a_full_refresh(monkeypatch):
    """KI-216 / FIX-0039: on blackbox-main-f the heavy refresh never completed (no
    verified graph), so membership had no caller and the node sat unsubscribed
    for 7+ minutes. The beat always runs, so membership — now the verified graph's
    subscription with its shared memory — runs on the beat."""
    calls = []
    monkeypatch.setattr(pulse_beat, "DkgClient", dkg_client_fake(lambda *a, **k: object()))
    monkeypatch.setattr(pulse_beat.community, "ensure_community_subscription",
                        lambda client, cfg: calls.append(cfg.context_graph_id) or (True, "subscribed"))
    monkeypatch.setattr(refresh_cycle, "_retry_shares", lambda client, cfg: None)   # lazy import inside the beat
    monkeypatch.setattr(refresh_cycle, "peek", lambda cfg: compiler.Ruleset())
    monkeypatch.setattr(pulse_beat.community.PULSE, "changed", lambda client, cfg, applied=None: False)
    cfg = BlackboxConfig(context_graph_id=GRAPH)
    pulse_beat._background_pulse(cfg)
    assert calls == [GRAPH]


# ------------------------------------------------ one probe per machine, not per process (2026-10-22)

def test_processes_on_one_machine_share_the_probe_slot(tmp_path):
    """Ten protected profiles used to run ten whole-tier counts every interval."""
    from plugins.blackbox.kernel.bounded_files import ProbeStamp

    clock = _Clock()
    stamp = tmp_path / "community-pulse.stamp"
    first, second = (pulse_module.CommunityPulse(clock=clock, stamp=ProbeStamp(stamp)) for _ in range(2))

    assert first.due(20) is True
    assert second.due(20) is False            # the slot is taken for this interval
    clock.now += 19
    assert second.due(20) is False            # still inside the first claim's interval
    clock.now += 1
    assert second.due(20) is True             # and now the second process takes it
    assert first.due(20) is False


def test_an_unwritable_stamp_never_blocks_a_probe(tmp_path):
    from plugins.blackbox.kernel.bounded_files import ProbeStamp

    pulse = pulse_module.CommunityPulse(clock=_Clock(), stamp=ProbeStamp(tmp_path / "missing-dir" / "x" / "stamp"))
    assert pulse.due(20) is True


# ------------------------------------------------------------------ the live generation is never edited

def _community_rule(identifier: str) -> dict:
    return {"identifier": identifier, "source": "community", "severity": "medium"}


def test_a_derived_ruleset_has_its_own_tables_and_shares_the_rules():
    rule = _community_rule(THREAT)
    live_rules = compiler.Ruleset(ioc={THREAT: rule}, skill=[rule], community={THREAT: rule}, synced_at=5.0)
    live_rules.graph_entries("community")                     # fill the per-generation cache
    copy = live_rules.derive()
    del copy.ioc[THREAT]
    copy.skill.append(_community_rule("skill:other"))
    copy.community.clear()
    copy.synced_at = 9.0
    assert live_rules.ioc == {THREAT: rule} and live_rules.skill == [rule] and live_rules.community == {THREAT: rule}
    assert live_rules.synced_at == 5.0 and copy._graph_entries_cache == {}
    assert live_rules.derive().ioc[THREAT] is rule            # the rules themselves are shared, not copied


def test_hooks_keep_the_community_rules_while_the_pulse_reads_the_node(monkeypatch):
    """The pulse used to delete the community rules from the generation hooks were reading,
    then read the node for seconds, and only then put them back."""
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH)
    live_rules = compiler.Ruleset(context_graph_id=VM_GRAPH, ioc={THREAT: _community_rule(THREAT)},
                                  community={THREAT: _community_rule(THREAT)}, synced_at=time.time())
    refresh_cycle._memory.store(live_rules)
    seen_during_read = []

    def node_read(rs, client, config, prior):
        seen_during_read.append((THREAT in refresh_cycle._memory.memory_only().ioc, rs is live_rules))

    monkeypatch.setattr(community_tier, "apply_community_tier", node_read)
    monkeypatch.setattr(pulse_beat.curator_tier, "withdraw_revoked", lambda rs, client, config: 0)
    pulse_beat._reapply_community(cfg, object())
    assert seen_during_read == [(True, False)]                # still served; the pulse works on a copy
    assert THREAT in live_rules.ioc and refresh_cycle._memory.memory_only() is not live_rules


def test_a_revocation_seen_on_the_pulse_is_served_before_the_slower_community_read(monkeypatch):
    cfg = BlackboxConfig(report=True, context_graph_id=VM_GRAPH)
    verified = {"identifier": THREAT, "source": "public", "severity": "high"}
    refresh_cycle._memory.store(compiler.Ruleset(context_graph_id=VM_GRAPH, ioc={THREAT: verified}, synced_at=time.time()))

    def revoke(rs, client, config):
        rs.curator_revoked = rs.curator_revoked | {THREAT}
        return rs.drop_identifiers({THREAT})

    served_during_read = []
    monkeypatch.setattr(pulse_beat.curator_tier, "withdraw_revoked", revoke)
    monkeypatch.setattr(community_tier, "apply_community_tier",
                        lambda rs, client, config, prior: served_during_read.append(THREAT in refresh_cycle._memory.memory_only().ioc))
    pulse_beat._reapply_community(cfg, object())
    assert served_during_read == [False]                      # the reduction did not wait for the read


def test_keeping_the_last_good_generation_leaves_the_one_in_use_untouched():
    cfg = BlackboxConfig(context_graph_id=VM_GRAPH)
    in_use = compiler.Ruleset(context_graph_id=VM_GRAPH, ioc={THREAT: _community_rule(THREAT)}, synced_at=5.0)
    kept = refresh_cycle._reuse_generation(in_use, VM_GRAPH, None, cfg)
    assert kept is not in_use and in_use.synced_at == 5.0 and kept.synced_at > 5.0
    assert kept.ioc == in_use.ioc and refresh_cycle._memory.memory_only() is kept


def test_a_derived_ruleset_keeps_the_read_state_set_after_a_refresh():
    live_rules = compiler.Ruleset()
    live_rules.community_read_unavailable = True              # set by the community tier, not a declared field
    assert live_rules.derive().community_read_unavailable is True
