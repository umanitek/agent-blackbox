"""A verdict made where the rule map can not be read says it was judged without the threat graph (review Low on the
rule map's closure).

The rule map (``ruleset.json``) is closed to agents. A sandboxed agent's hook judges a call itself only while the
engine does not answer, and inside the sandbox it can not read the map: it judges with the local checks alone. Such a
verdict said nothing of that; it now carries the note (``ToolCallVerdict.notes``, recorded on the session), and the
map is not read at all there (an unread map read as no rules, and started a refresh from inside the sandbox).
"""

from __future__ import annotations

import os
import sys

import pytest

from plugins.blackbox import guard, ruleset

pytestmark = pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="an unreadable file needs a POSIX non-root user")


@pytest.fixture
def map_closed(tmp_path, monkeypatch):
    home = tmp_path / "bb"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    rules = home / "ruleset.json"
    rules.write_text("{}", encoding="utf-8")
    os.chmod(rules, 0)   # what the sandbox does to an agent's read of it
    yield
    os.chmod(rules, 0o600)


def test_a_verdict_where_the_map_can_not_be_read_says_it_was_judged_without_the_threat_graph(map_closed, monkeypatch):
    refreshed = []
    monkeypatch.setattr(ruleset, "get", lambda *args, **kwargs: refreshed.append(1) or ruleset.Ruleset())
    verdict = guard.tool_call_verdict("terminal", {"command": "echo hi"})
    assert any(guard.JUDGED_WITHOUT_GRAPH in note for note in verdict["notes"]), verdict["notes"]
    assert refreshed == [], "the map that can not be read is not read"


def test_a_verdict_with_the_map_readable_has_no_such_note(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    verdict = guard.tool_call_verdict("terminal", {"command": "echo hi"})
    assert not any("without the threat graph" in note for note in verdict["notes"])
