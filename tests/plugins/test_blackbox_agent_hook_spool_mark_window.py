"""A flood of journal marks can not hide a refusal whose spooled record the agent deleted.

Security finding (OS attack-surface map DOM-006 N12.12: the hook spool's journal marks, Linux). A refusal
made while the dashboard is away is spooled to a folder the sandbox leaves writable, and also marked in
the person's system journal; ``spool.replay`` reports a mark whose spooled file is gone as a HIGH
"record removed" finding. But the marks are selected only by their identifier (``blackbox-hook``),
which any process of the person can write (``logger -t blackbox-hook``, ``systemd-cat``), with any
``BLACKBOX_*`` fields; and one look read at most ``MAX_JOURNAL_MARKS`` (500) marks after the cursor (now paged, up to the window).
So an agent deletes its refusal's spooled file and writes 500 marks naming spool ids already replayed:
none of them raises anything, the real mark falls outside the window, and the deletion goes unseen. A
full window is could-not-tell, never a complete read (LES-PENDING-6de9d4).

Contract: a look whose journal read came back full is reported (some marks may not have been read);
a look below the cap that names only replayed records reports nothing (control). Red on the land tip.
In-process; the journal is faked at the observer's OS seam.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.agent_hooks.observe import platform as observe_platform
from plugins.blackbox.agent_hooks.protect import spool
from plugins.blackbox.kernel.bounded_files import write_json_object

WINDOW = observe_platform.JOURNAL_WINDOW   # one look's journal read (the Linux reader pages up to it)
REPLAYED = "1-2-0123abcd"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "bb").mkdir()
    Path(spool._cursor_path()).parent.mkdir(parents=True, exist_ok=True)
    Path(spool._cursor_path()).write_text("s=1", encoding="utf-8")   # past the first look, which only sets the place
    write_json_object(spool._state_path(), {"replayed": [REPLAYED]}, what="test: a record already replayed")
    return tmp_path


def _marks(count: int) -> list[dict[str, str]]:
    return [{"BLACKBOX_SPOOL_ID": REPLAYED, "BLACKBOX_AGENT": "claude-code", "BLACKBOX_EVENT": "pre_tool",
             "BLACKBOX_TOOL": "Bash"} for _ in range(count)]


def _reported() -> list[dict]:
    return audit.read_findings(limit=50)


def test_a_short_look_naming_only_replayed_records_reports_nothing(machine, monkeypatch):   # control
    monkeypatch.setattr(observe_platform, "journal_marks", lambda tag, cursor: _marks(3))
    spool.replay()
    assert not _reported()


def test_a_full_journal_window_is_reported_as_marks_not_read(machine, monkeypatch):
    monkeypatch.setattr(observe_platform, "journal_marks", lambda tag, cursor: _marks(WINDOW))
    spool.replay()
    assert _reported(), ("a full window of journal marks naming replayed records was read as complete: "
                         "a refusal mark pushed past it, and its deleted record, go unseen")



def _unknown(count: int) -> list[dict[str, str]]:
    return [{"BLACKBOX_SPOOL_ID": f"9-{index}-0badc0de", "BLACKBOX_AGENT": "claude-code", "BLACKBOX_EVENT": "pre_tool",
             "BLACKBOX_TOOL": f"Bash{index}"} for index in range(count)]


def _removed_writes(monkeypatch) -> list[dict]:
    """Every removed-record finding the look writes (the audit's reader folds identical ones)."""
    written: list[dict] = []
    real = audit.record_for

    def record_for(agent, *, event, findings=None, **rest):
        if event == spool.REMOVED_EVENT:
            written.extend(findings or [])
        return real(agent, event=event, findings=findings, **rest)

    monkeypatch.setattr(audit, "record_for", record_for)
    return written


def test_a_flood_of_marks_naming_unknown_records_is_one_finding_past_the_first_few(machine, monkeypatch):
    """G1.3 (LOOP-012): with the reader paging up to the window, 10,000 forged marks naming records that
    never existed wrote 10,000 HIGH findings in one look, rotating real ones out of the size-capped
    audit log. The first few stay one finding each; the rest are counted in ONE more, never dropped."""
    written = _removed_writes(monkeypatch)
    monkeypatch.setattr(observe_platform, "journal_marks", lambda tag, cursor: _unknown(1000))
    spool.replay()
    assert len(written) == spool.MAX_REMOVED_FINDINGS + 1, f"{len(written)} findings written for one look"
    assert str(1000 - spool.MAX_REMOVED_FINDINGS) in written[-1]["evidence"], "the marks past the first few are not counted"


def test_a_few_marks_naming_removed_records_are_each_their_own_finding(machine, monkeypatch):
    written = _removed_writes(monkeypatch)
    monkeypatch.setattr(observe_platform, "journal_marks", lambda tag, cursor: _unknown(3))
    spool.replay()
    assert len(written) == 3


def test_a_look_cut_short_is_reported_as_marks_not_read(machine, monkeypatch):
    """Verifier on 35f2f2c7ef: a look the reader ended early (a page timed out after full pages) is
    could-not-tell like a full window, however few marks it holds."""
    monkeypatch.setattr(observe_platform, "journal_marks", lambda tag, cursor: observe_platform.cut_short(_marks(1000)))
    spool.replay()
    assert _reported(), "a look cut short read as complete"


def test_a_look_that_read_nothing_because_the_journal_failed_is_reported(machine, monkeypatch):
    """Review nit on 22b7fd860f: an empty look cut short (the first page failed) was turned into []
    by the spool and nothing was reported."""
    monkeypatch.setattr(observe_platform, "journal_marks", lambda tag, cursor: observe_platform.cut_short([]))
    spool.replay()
    assert _reported(), "a journal that could not be read read as one with no marks"
