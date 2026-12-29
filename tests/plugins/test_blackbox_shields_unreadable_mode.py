"""A shield whose saved settings can not be read keeps protecting (security finding
2026-12-22-a-shield-whose-mode-can-not-be-read-read-1f88a1; LES-159, LES-166). Found in review: a corrupt shield
section (not a mapping, a switch that is not true or false) was read as "absent", so the shield ran as OFF — its
protection failed open, silently. Contracts, on a REAL shield (Network Shield) with only the config read faked:

* a section that is there but corrupt is never "off": the shield keeps enforcing the last mode it read well in this
  process (its switch and its lists), marked ``unreadable``;
* with no good read yet, it enforces its protective default: on, with no optional choice;
* each failure is ONE HIGH finding until the shield reads well again (then a new failure is a new one), also across
  processes: every hook call is a process of its own, so a failure that lasts is one finding per hour (its repeats
  counted on the next), never one per hook call (the review's AK1); a mark that can not be kept never drops one,
  and a finding the audit log did not keep is never marked told, so the next process tells it (the review's fix);
* an absent section is still the shield's defaults (no finding), and a readable one reads as written;
* while it can not be read, the dashboard's Save holds a change to it (switching it off) for the person.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

GOOD = {"shields": {"network-shield": {"enabled": True, "block": ["bad.example"]}}}
CORRUPT = ({"shields": {"network-shield": "not a mapping"}}, {"shields": "not a mapping"},
           {"shields": {"network-shield": {"enabled": "yes", "block": ["bad.example"]}}})


@pytest.fixture()
def entry(monkeypatch, tmp_path):
    """The config entry the shields read, as a test sets it; and a fresh memory of good reads."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    config, modes = load_blackbox("kernel.config"), load_blackbox("shields.modes")
    current = {"entry": {}}
    monkeypatch.setattr(config, "shield_entry", lambda: current["entry"])
    monkeypatch.setattr(modes, "_LAST_GOOD", {}, raising=False)   # raising=False: the parent had no such memory
    monkeypatch.setattr(modes, "_FAILING", set(), raising=False)
    recorded = []
    written = {"ok": True}   # what the audit log answers: whether the row was kept

    def record(**row):
        if written["ok"]:
            recorded.append(row)
        return written["ok"]
    monkeypatch.setattr(load_blackbox("audit"), "record", record)
    current["written"] = written
    current["recorded"] = recorded
    return current


def _mode():
    return load_blackbox("shields").snapshot().mode("network-shield")


def _new_process(monkeypatch):
    """What a new hook process starts with: no memory of good reads or of failures."""
    modes = load_blackbox("shields.modes")
    monkeypatch.setattr(modes, "_LAST_GOOD", {}, raising=False)
    monkeypatch.setattr(modes, "_FAILING", set(), raising=False)


def _findings(entry):
    return [row for row in entry["recorded"] if row["event"] == "shields.settings_unreadable"]


@pytest.mark.parametrize("corrupt", CORRUPT, ids=["section", "shields", "switch"])
def test_a_corrupt_section_keeps_enforcing_the_last_good_mode(entry, corrupt):
    entry["entry"] = GOOD
    good = _mode()
    assert good.enabled and good.options["block"] == ("bad.example",) and not good.unreadable
    entry["entry"] = corrupt
    kept = _mode()
    assert kept.enabled and kept.options["block"] == ("bad.example",) and kept.unreadable


def test_with_no_good_read_it_enforces_its_protective_default(entry):
    entry["entry"] = CORRUPT[0]
    kept = _mode()
    assert kept.enabled and kept.unreadable


def test_each_failure_is_one_high_finding_until_it_reads_again(entry):
    entry["entry"] = CORRUPT[0]
    _mode(), _mode(), _mode()
    assert len(_findings(entry)) == 1 and _findings(entry)[0]["findings"][0]["severity"] == "high"
    entry["entry"] = GOOD
    _mode()
    entry["entry"] = CORRUPT[0]
    _mode()
    assert len(_findings(entry)) == 2


def test_an_absent_section_is_the_defaults_and_no_finding(entry):
    entry["entry"] = {}
    mode = _mode()
    assert not mode.unreadable and not mode.enabled and _findings(entry) == []


def test_while_it_can_not_be_read_switching_it_off_waits_for_the_person(tmp_path, monkeypatch, entry):
    v1 = build_v1(tmp_path, monkeypatch)
    entry["entry"] = CORRUPT[0]
    answer = v1.client.post("/api/settings", json={"shields": {"network-shield": {"enabled": False}}},
                            headers={"X-Blackbox-Token": v1.token})
    assert answer.status_code == 428, answer.text


def test_a_failure_that_lasts_is_one_finding_across_hook_processes(entry, monkeypatch):
    entry["entry"] = CORRUPT[0]
    _mode()
    for _ in range(3):
        _new_process(monkeypatch)
        assert _mode().unreadable
    assert len(_findings(entry)) == 1


def test_after_the_hour_the_next_finding_counts_the_repeats(entry, monkeypatch):
    modes, clock = load_blackbox("shields.modes"), {"now": 1_000_000.0}
    monkeypatch.setattr(modes, "_now", lambda: clock["now"], raising=False)
    entry["entry"] = CORRUPT[0]
    _mode()
    _new_process(monkeypatch)
    _mode()
    clock["now"] += getattr(modes, "REPEAT_WINDOW_SECONDS", 3600) + 1
    _new_process(monkeypatch)
    _mode()
    findings = _findings(entry)
    assert len(findings) == 2 and findings[1]["detail"]["repeats"] == 1


def test_a_good_read_clears_the_mark_so_a_new_failure_is_told(entry, monkeypatch):
    entry["entry"] = CORRUPT[0]
    _mode()
    entry["entry"] = GOOD
    _mode()
    entry["entry"] = CORRUPT[0]
    _new_process(monkeypatch)
    _mode()
    assert len(_findings(entry)) == 2


def test_a_mark_that_can_not_be_kept_never_drops_a_finding(entry, monkeypatch, tmp_path):
    (tmp_path / "bb").write_text("a file where the folder should be", encoding="utf-8")
    entry["entry"] = CORRUPT[0]
    _mode()
    _new_process(monkeypatch)
    _mode()
    assert len(_findings(entry)) == 2


def test_a_finding_the_log_did_not_keep_is_told_by_the_next_process(entry, monkeypatch):
    """The mark says "told" only once the finding was written: a failed write must not hide the next one."""
    entry["entry"] = CORRUPT[0]
    entry["written"]["ok"] = False   # this process's finding is not kept (a full disk, a locked log)
    _mode()
    assert _findings(entry) == []
    entry["written"]["ok"] = True
    _new_process(monkeypatch)
    _mode()
    assert len(_findings(entry)) == 1
