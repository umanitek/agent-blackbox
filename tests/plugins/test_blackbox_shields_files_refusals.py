"""The plugin's side of the helper's live sandbox refusals (G21.1; LOOP-001 cycle 39;
``shields/files/refusals.py``).

The watch-plan announces ``event_kinds: ["sandbox_refusal"]``, and only then does the helper send the
kind (LES-226). The file-report records each refusal on the agent its pid belongs to. One inside a
protected item is skipped, because ``denied`` already reports it. A malformed refusal, or an event of
a kind this plugin does not read, is dropped and counted, and never fails the batch that carries
real changes. Red on the base 7a270445e3: no announcement, and a sandbox_refusal event failed the
whole report with 400.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from plugins.blackbox import audit
from plugins.blackbox.shields import helper_link
from plugins.blackbox.shields.files import api, changes, mode as files_mode, refusals

VAULT = "~/Documents/BlackboxVault"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    changes.reset()
    for state in (refusals._seen, refusals._held_said, refusals.held_back):
        state.clear()
    refusals._held_state["loaded"] = False
    return tmp_path


@pytest.fixture
def recorded(monkeypatch):
    seen: list[tuple] = []
    monkeypatch.setattr(audit, "record_for", lambda recorder, event, findings, detail, at=None: seen.append((recorder, event, findings, detail)))
    return seen


def _refusal(**fields):
    return {"kind": "sandbox_refusal", "ts": 100, "program": "curl", "pid": 4242, "refused": "internet", **fields}


def test_the_watch_plan_announces_the_refusal_kind(monkeypatch):
    monkeypatch.setattr(api, "_sync_sandbox", lambda: None)
    monkeypatch.setattr(helper_link, "signed", lambda plan, params: plan)
    plan = api.watch_plan(None, {})
    assert plan["event_kinds"] == ["sandbox_refusal", "sandbox_refusal_held", "sandbox_refusals_dropped", "sandbox_refusals_gap"]


def test_a_refusal_outside_protected_items_is_recorded_on_the_agent_its_pid_belongs_to(home, recorded):
    owner = SimpleNamespace(instance="inst-1", agent="codex")
    kept = changes.record([_refusal(host="93.184.216.34:443")], files_mode.build(True, protected=(VAULT,)), now=100,
                          owner_of_pid=lambda pid: owner if pid == 4242 else None)
    assert kept == [], "a refusal is not a file change"
    assert len(recorded) == 1
    _recorder, event, findings, detail = recorded[0]
    assert event == "sandbox_deny" and detail["agent"] == "codex" and detail["session_id"] == "inst-1"
    assert findings[0]["matched"] == "internet" and "93.184.216.34:443" in findings[0]["title"]


def test_a_protected_items_refusal_that_arrives_is_recorded_as_file_shields_hit(home, recorded):
    """The helper sends one only when its protected-paths stream does not read that path (a file
    created later, past its first 64): recorded as File Shield's hit, never lost."""
    inside = str(home / "Documents/BlackboxVault/notes.txt")
    changes.record([_refusal(refused="protected", path=inside)], files_mode.build(True, protected=(VAULT,)), now=100)
    assert [f["identifier"] for _r, _e, findings, _d in recorded for f in findings] == ["files:folder-hit"]   # the vault is a folder


def test_an_unknown_kind_or_a_malformed_refusal_never_fails_the_batch(home, recorded):
    kept = changes.record([{"path": str(home / "Downloads/new.dmg"), "kind": "created", "ts": 11},
                           {"path": "/x", "kind": "exploded"},
                           _refusal(refused="NOT A LABEL"),
                           _refusal(host="bad\nhost")], files_mode.build(True), now=100)
    assert [c.kind for c in kept] == ["created"], "the real change is kept"
    assert changes.unknown_kinds.get("exploded") == 1
    assert refusals.dropped >= 2 and recorded == []


def test_a_refusal_of_a_file_kept_closed_for_blackbox_is_self_protection_tamper(home, recorded):
    """Review of 6993d0b426 (Medium): skipping it lost the self-protection hit whenever the denied
    stream did not read the path. Now it is recorded as the self-protection hit it is."""
    hook = str(home / ".claude/settings.json")
    changes.record([_refusal(refused="protected", path=hook)], files_mode.build(True), now=100, self_protected=(hook,))
    assert [f["fields"]["route"] for _r, _e, findings, _d in recorded for f in findings] == ["self"]


def test_the_same_refusal_again_within_a_minute_is_a_repeat_not_a_new_record(home, recorded):
    """Cycle 39 review (Medium): every refusal became an audit and protection-log entry."""
    mode = files_mode.build(True)
    for n in range(5):
        changes.record([_refusal(host="93.184.216.34:443", ts=100 + n)], mode, now=100 + n)
    changes.record([_refusal(host="93.184.216.34:443", pid=99, ts=105)], mode, now=105)
    later = 100 + refusals.REPEAT_SECONDS + 1
    changes.record([_refusal(host="93.184.216.34:443", ts=later)], mode, now=later)
    assert len(recorded) == 3, "the first, another process's, and the same one a minute later"


def test_held_back_counts_reach_the_person_once_a_minute_and_on_the_card(home, recorded):
    """The review: the counts only reached a log line and were lost on a restart. Now one summary
    record per label a minute, kept across a restart, shown on File Shield's card."""
    from plugins.blackbox.shields.files import status
    mode = files_mode.build(True)
    held = lambda label, count, ts: {"kind": "sandbox_refusal_held", "ts": ts, "refused": label, "count": count}
    changes.record([held("internet", 300, 50), held("keychain", 2, 51)], mode, now=100)
    changes.record([held("internet", 12, 52)], mode, now=110)   # within the minute: counted, no new record
    changes.record([held("internet", 5, 53)], mode, now=100 + refusals.HELD_EVERY_SECONDS)
    titles = [f["title"] for _r, _e, findings, _d in recorded for f in findings]
    assert titles[0].startswith("Blackbox's sandbox held back 300 internet") and len(titles) == 3, titles
    assert "317 internet" in titles[2]
    refusals.held_back.clear()
    refusals._held_state["loaded"] = False   # a dashboard restart
    assert refusals.held_counts() == {"internet": 317, "keychain": 2}
    card = status.build(mode).as_json()
    rows = [row for section in card["sections"] for row in section["rows"]]
    assert any("held back" in row["text"] and "317 internet" in row["sub"] for row in rows), rows


def test_the_agent_timeline_names_the_kind_not_a_protected_item():
    """Cycle 39 review (Low-Medium): every sandbox_deny was worded as a protected-item hit."""
    from plugins.blackbox.agent_hooks.instances import kernel_refusals
    said = kernel_refusals._reason({"route": "sandbox", "refused": "internet", "path": "93.184.216.34:443"}, "93.184.216.34:443", "curl")
    assert "internet" in said and "protected" not in said


def test_a_held_count_that_can_not_be_saved_never_fails_the_batch(home, recorded):
    """The review / LES-PENDING-d0a9dd: saving the held-back counts raised through changes.record,
    and the whole batch failed, a real change with it. A folder where the file goes makes the save fail."""
    (home / "bb" / "file-shield" / "refusals-held.json").mkdir(parents=True)
    kept = changes.record([{"kind": "sandbox_refusal_held", "ts": 50, "refused": "internet", "count": 7},
                           {"path": str(home / "Downloads/new.dmg"), "kind": "created", "ts": 51}], files_mode.build(True), now=100)
    assert refusals.held_back == {"internet": 7}, "kept in memory"
    assert len(recorded) == 1, "the summary record is still written"
    assert [c.kind for c in kept] == ["created"], "the batch's real change is kept"
