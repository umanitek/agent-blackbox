"""What Blackbox found while its dashboard was starting is told once (BB-398, BB-387; plugins/blackbox/notify/sources.py).

The notifier's first reading only learns, so a start does not repeat old news. An entry taken out of an agent's settings
while the dashboard was stopped is put back and recorded in the same moment the dashboard starts, before that first
reading: the HIGH finding was there, and nobody was told. Contract:

- a lost entry, or a changed hook, recorded before the first reading is told, once, also over the next start;
- one from long ago, and any other finding from before the start, is not news;
- every row is written by the product's writer and read by its reader.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox import attach, audit
from plugins.blackbox.dashboard.background import entry_reports
from plugins.blackbox.notify import deliver, feed, policy, sources


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    for name in ("HOME", "HERMES_HOME", "BLACKBOX_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    feed.reset()
    yield
    feed.reset()


def _started() -> list[tuple[str, str]]:
    """What the notifier of a dashboard that starts now publishes in its first two looks."""
    feed.reset()
    collector = sources.Collector(read_alerts=list, read_live=dict, read_asks=list, read_owners=lambda: lambda row: None)
    pump = deliver.Pump(collector=collector, send=lambda *_: None, read_policy=lambda: policy.parse({}))
    now = time.time()
    return [(notice.kind, notice.title) for step in (now, now + 2) for notice in pump.step(step)]


def _record(identifier: str, ago: float = 0.0, title: str = "x") -> None:
    audit.record_for("claude-code", event="pre_tool_call", at=time.time() - ago, detail={"decision": "flag", "tool_call_id": f"{identifier}:{ago}"},
                     findings=[{"identifier": identifier, "category": "self-protection", "severity": "high", "title": title, "tool_name": "",
                                "evidence": "", "confirmed": False, "source": "custom", "fields": {}}])


@pytest.mark.parametrize("kind, agent", [("hermes", "Hermes"), ("openclaw", "OpenClaw")])
@pytest.mark.parametrize("outcome", [attach.entry_watch.RESTORED, attach.entry_watch.NOT_RESTORED, attach.entry_watch.UNREADABLE])
def test_a_lost_entry_said_as_the_dashboard_starts_is_told_once(tmp_path, kind, agent, outcome):
    attach.entry_watch.record.leave({"kind": kind, "target": str(tmp_path / f".{kind}"), "outcome": outcome})
    entry_reports.record()
    [(told, title)] = _started()
    assert told == "agent-entry" and agent.lower() in title.lower()
    assert _started() == [], "the next start does not say it again"


def test_a_hook_changed_while_the_dashboard_was_stopped_is_told():
    _record("self-protection:agent-hook-changed", title="Blackbox's hook was changed")
    assert _started() == [("own-hook", "Blackbox's hook was changed")]


def test_old_news_and_other_findings_from_before_the_start_are_not_told():
    _record("self-protection:agent-entry-removed", ago=25 * 3600)
    _record("escalation:terminal:remote-script-pipe")
    assert _started() == []
