"""The Overview through v1, owner only (engine SDK; the companion app's Overview screen).

The companion app's Overview read four old routes and counted for itself: ``GET /api/audit?limit=500`` (the actions
of the last 24 hours, a page at a time, so a busy day read "500+"), Network Shield's ``/overview`` (its enforcer),
and ``GET /api/health`` (the health items ``blackbox status`` prints). Contracts of ``GET /api/v1/overview``
(``overview.get``):
- ``today_checked`` counts the agent actions the activity trail holds from the last 24 hours (a rolling window, as
  the old page counted), exactly, from the same reader as ``GET /api/audit`` (``audit.read_audit``): a finding's own
  row beside its action is not an action, an older row is not counted;
- ``enforcer`` is Network Shield's enforcer as its own page reads it (``enforcer_status.summary``): ``running`` only
  while the system protection helper is installed and its last report is fresh — a stale report is not running,
  whatever it said — with its refused lookups and firewall drops;
- ``items`` are the SAME health items ``GET /api/health`` serves (message, what to do, red, and its class as
  ``kind``), and ``ruleset_age`` the seconds since the ruleset was last synced (None when never);
- an agent, and any program without the owner key, is refused: enforcer counts and health items are the owner's;
- both clients read it (``bb.overview.get()``).
Red on the branch before the route existed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"
DAY = 24 * 60 * 60
OVERVIEW_FIELDS = {"today_checked", "enforcer", "items", "ruleset_age"}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1):
    as_plain_program(v1)
    return v1.client.get("/api/v1/overview", headers={"X-Blackbox-Token": v1.bearer})


def _old_row(v1, age_seconds: float, event: str = "pre_tool_call") -> None:
    """A row written *age_seconds* ago, straight to the log (``audit.record`` stamps the time now)."""
    row = {"ts": time.time() - age_seconds, "event": event, "framework": "hermes",
           "detail": {"tool_name": "terminal", "tool_call_id": f"old-{age_seconds}"}}
    with (v1.home / "audit.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(row) + "\n")


def test_today_checked_counts_the_last_24_hours_actions_from_the_trail(v1):
    audit = load_blackbox("audit")
    audit.record(event="pre_api_request", detail={"session_id": "s1", "model": "m"})
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "tool_call_id": "t1",
                                                "decision": "allow"})
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "tool_call_id": "t2",
                                                "decision": "block"},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain"}])
    _old_row(v1, 2 * DAY)          # yesterday's and older: not today's
    _old_row(v1, DAY - 600)        # 23 h 50 min ago: inside the window
    answer = _owner(v1)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert set(body) == OVERVIEW_FIELDS
    rows = audit.read_audit(limit=1000)
    assert any(row.get("event") == "flagged" for row in rows)   # the finding's own row is in the trail …
    since = time.time() - DAY
    expected = sum(1 for row in rows if (row.get("ts") or 0) >= since and row.get("event") != "flagged")
    assert body["today_checked"] == expected == 4               # … and is no action of its own


def _report(v1, *, age: float, blocked: int, dropped: int) -> None:
    state = {"enforcer": {"reported_at": time.time() - age, "running": True, "dns_active": True},
             "blocked_total": blocked, "firewall_dropped": dropped}
    folder = v1.home / "network-shield"
    folder.mkdir(exist_ok=True)
    (folder / "state.json").write_text(json.dumps(state), encoding="utf-8")


def test_the_enforcer_is_running_only_while_the_helper_reports_now(v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("kernel.system_helper"), "installed", lambda: True)
    summary = load_blackbox("shields.network.protect.enforcer_status").summary
    _report(v1, age=5, blocked=7, dropped=3)
    fresh = _owner(v1).json()["enforcer"]
    assert fresh == {"running": True, "blocked_total": 7, "firewall_dropped": 3}
    assert fresh["running"] is summary()["running"]             # Network Shield's own reading, not a copy
    _report(v1, age=10_000, blocked=7, dropped=3)              # a report long gone: the helper is not reporting now
    assert _owner(v1).json()["enforcer"] == {"running": False, "blocked_total": 7, "firewall_dropped": 3}
    monkeypatch.setattr(load_blackbox("kernel.system_helper"), "installed", lambda: False)
    _report(v1, age=5, blocked=7, dropped=3)                   # a fresh report, but the helper was removed
    assert _owner(v1).json()["enforcer"]["running"] is False


def test_the_health_items_are_the_dashboards_own(v1):
    answer = _owner(v1)
    assert answer.status_code == 200, answer.text
    items = answer.json()["items"]
    served = v1.client.get("/api/health").json()["items"]
    assert served, "a fresh home has health items (no node, no ruleset)"
    assert items == [{"message": item["message"], "what_to_do": item["what_to_do"], "red": item["red"],
                      "kind": item["class"]} for item in served]
    assert all(not item["red"] for item in items if item["kind"] == "info")


def test_the_ruleset_age_is_seconds_since_the_last_sync(v1, monkeypatch):
    assert _owner(v1).json()["ruleset_age"] is None             # never synced
    ruleset = load_blackbox("ruleset")
    synced = load_blackbox("ruleset.compiler").Ruleset()
    synced.synced_at = time.time() - 120
    monkeypatch.setattr(ruleset, "peek", lambda cfg=None: synced)
    age = _owner(v1).json()["ruleset_age"]
    assert 120 <= age < 180


def test_an_agent_and_a_program_without_the_owner_key_are_refused(v1):
    as_agent(v1)
    assert v1.client.get("/api/v1/overview").status_code == 403
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.get("/api/v1/overview", headers={"X-Blackbox-Token": v1.bearer}).status_code == 403
    as_plain_program(v1)
    assert v1.client.get("/api/v1/overview").status_code in (401, 403)


def test_an_engine_with_no_health_reader_says_it_can_not_tell(tmp_path):
    """An Engine whose app wired no health reader never answers an empty, healthy-looking list."""
    engine = load_blackbox("engine")
    front = engine.Engine(home=tmp_path, port=0, wiring=engine.Wiring())
    with pytest.raises(LookupError):
        front.overview()


_OVERVIEW = {"today_checked": 42, "enforcer": {"running": True, "blocked_total": 9, "firewall_dropped": 2},
             "items": [{"message": "the node is not answering", "what_to_do": "wait", "red": True, "kind": "action"}],
             "ruleset_age": 61.5}


class _Stub:
    """A connection that answers every request with :data:`_OVERVIEW` and keeps what was asked."""

    def __init__(self, body):
        self.asked, self.body = [], body

    def request(self, method, path, **request):
        from blackbox.transport import Answer
        self.asked.append((method, path))
        return Answer(200, json.loads(json.dumps(self.body)))


def test_the_python_client_reads_the_overview():
    from blackbox import models, namespaces
    stub = _Stub(_OVERVIEW)
    overview = namespaces.Overview(stub).get()
    assert stub.asked == [("GET", "/api/v1/overview")]
    assert isinstance(overview, models.Overview) and overview.today_checked == 42 and overview.ruleset_age == 61.5
    assert isinstance(overview.enforcer, models.OverviewEnforcer) and overview.enforcer.running is True
    assert (overview.enforcer.blocked_total, overview.enforcer.firewall_dropped) == (9, 2)
    (item,) = overview.items
    assert isinstance(item, models.OverviewHealthItem) and (item.kind, item.red) == ("action", True)
    never = namespaces.Overview(_Stub({"today_checked": 0})).get()
    assert never.ruleset_age is None and never.items == () and never.enforcer.running is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_reads_the_overview():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'namespaces.js').as_uri())});
      const asked = [];
      const stub = (body) => ({{ request: async (method, path) => {{ asked.push([method, path]);
        return {{ status: 200, body, requestId: "r" }}; }} }});
      const full = await new ns.Overview(stub({json.dumps(_OVERVIEW)})).get();
      const bare = await new ns.Overview(stub({{ today_checked: 0 }})).get();
      console.log(JSON.stringify({{ asked, full, bare }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["asked"] == [["GET", "/api/v1/overview"], ["GET", "/api/v1/overview"]]
    assert shown["full"] == _OVERVIEW
    assert shown["bare"] == {"today_checked": 0, "enforcer": {"running": False, "blocked_total": 0, "firewall_dropped": 0},
                             "items": [], "ruleset_age": None}
