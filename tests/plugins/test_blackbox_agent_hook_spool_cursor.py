"""A journal place that was set and is gone is could-not-tell, never a quiet first look (LOOP-012 G1.2).

DOM-006 N12.12. The spool reads Blackbox's refusal marks from the system journal after a cursor it
keeps. The first look only sets that place (older marks are history). But a cursor DELETED after the
first look read as a first look again: the place jumped to the journal's end and every mark written
in between, a refused action whose spooled note was removed among them, was skipped unreported. The
Linux reader logs to the person's journal that it set a place, and a missing cursor after that is a
look cut short, which the spool reports (HIGH, could-not-tell) before the place is set again. In-process;
the journal is faked at the OS seam (the reader's own tests: test_blackbox_linux_journal_marks.py).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.agent_hooks.observe import platform as observe_platform
from plugins.blackbox.agent_hooks.protect import spool


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "bb").mkdir()
    journal_says_placed = {"yes": False}   # in the person's journal: no file of Blackbox's can remove it

    def journal(tag, cursor):   # the Linux reader: a missing place it set before is a look cut short
        if not Path(cursor).exists():
            Path(cursor).write_text("s=end", encoding="utf-8")
            removed, journal_says_placed["yes"] = journal_says_placed["yes"], True
            return observe_platform.cut_short([]) if removed else []
        return []

    monkeypatch.setattr(observe_platform, "journal_marks", journal)
    return tmp_path


def _not_read() -> list[dict]:
    return [finding for finding in audit.read_findings(limit=50) if finding.get("identifier") == spool.NOT_READ_ID]


def test_the_first_look_sets_the_place_and_reports_nothing(machine):
    spool.replay()
    assert spool._cursor_path().exists() and not _not_read()
    spool.replay()
    assert not _not_read(), "a later look with the place there reports nothing"


def test_a_place_removed_after_the_first_look_is_reported(machine):
    spool.replay()
    spool._cursor_path().unlink()
    spool.replay()
    assert _not_read(), "the marks between the removed place and the journal's end were skipped unreported"
    assert spool._cursor_path().exists(), "the place is set again"


def test_removing_the_place_with_every_file_beside_it_is_still_reported(machine):
    """Review FIX FIRST on 41c89d1e42: a marker beside the cursor was removed WITH it and nothing was
    reported. The proof that a place was set lives in the journal, out of an agent's reach."""
    spool.replay()
    for leftover in spool._cursor_path().parent.iterdir():
        if leftover.name.startswith("hook-journal"):
            leftover.unlink()
    spool.replay()
    assert _not_read()
