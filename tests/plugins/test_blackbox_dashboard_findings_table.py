"""The dashboard's findings table reads the engine's v1 API (engine SDK, the findings screen's move; DEC-324, DEC-325).

index.html's own code — ``loadFindings`` (the 4 s poll's findings read), ``renderFindings`` and what they draw with —
is run in Node by the page harness (tests/plugins/agent_views_render.mjs, ``index`` mode: the page's functions by
name, no browser, no server), every answer taken from the real ``GET /api/v1/findings`` over findings recorded through
the real audit writer. Contracts:

* the table draws each v1 finding: its title, severity, the agent that met it (an OpenClaw row as "OpenClaw / <its
  agent>"), its time from ``at`` (unix seconds); each row the table holds keeps its rule's source (the "AI review" and
  "secret" badges read it) and its ``occurrence`` (the finding's dialog reads its conversation by it);
* rows sharing a ``key`` are one row on screen, the one with the highest ``rank``;
* the table reads page after page with the cursor (at most 200 a page, the engine's cap) until it holds as many as it
  shows, or the engine has no next page;
* "Showing N of M" counts M from the page's ``total``; the severity sort ranks by severity, newest first within one;
* nothing reads ``/api/findings`` any more;
* in sandbox mode the table draws no sandbox test (they stay on the Local tab, which still reads them).

Red on 9e32e80e83 (the table read ``/api/findings``).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node runs the page's own code")

#: The page's declarations the table is made of (index.html); the rest of the page is stood in for (PRELUDE).
BLOCKS = ["function $(", "function esc(", "function num(", "function asList(", "function getJSON(", "function sevClass(",
          "var SEV ", "var SEV_RANK", "var CATS", "function catKey(", "var SRC_META", "function srcKey(",
          "function findingTime(", "function profileOf(", "function agentName(", "function fwLabel(",
          "var FINDINGS_PAGE", "var findingsRequestGeneration", "var findingsCache", "var sandboxLocal", "var findingsSort",
          "var threatAlertsEnabled", "var knownFindingKeys", "var knownFindingOrder", "var MAX_KNOWN_FINDINGS",
          "var unreadThreatCount", "var findingsRendered", "function v1(",
          "var findingsMoreBtn", "if (findingsMoreBtn) findingsMoreBtn.addEventListener(",
          "function findingDisplayKey(", "function findingRepresentativeRank(", "function dedupeFindings(",
          "function findingNotificationKey(", "function processThreatNotifications(", "function sortedFindings(",
          "function agentTag(", "function typeTag(", "function reasonCell(", "function findingRowHTML(",
          "function fmtTime(", "function emptyRow(", "function criticalsIn(", "function criticalText(", "var lastStatus", "function renderFindings(", "function loadSandboxLocal(",
          "function findingRow(", "function readFindings(", "function loadFindings("]
PRELUDE = "\n".join([
    "function fwIcon() { return ''; }", "function fwColor() { return ''; }", "function catIconSVG() { return ''; }",
    "var shieldsUI = { findingMark: function () { return ''; }, onFindings: function () {} };",
    "function updateThreatNotificationUI() {}", "function checkFirstDetectionReadiness() {}",
    "function showThreatNotification(fresh) { document.getElementById('toasts').textContent += "
    "JSON.stringify(fresh.map(function (f) { return f.identifier; })); }"])
ELEMENTS = [["tbody", "findings-body"], ["div", "stat-findings"], ["div", "stat-findings-meta"], ["div", "findings-onboarding"],
            ["div", "findings-panel"], ["div", "findings-sort-control"], ["div", "findings-foot"], ["div", "findings-shown"],
            ["button", "findings-more"], ["div", "toasts"], ["div", "held"]]
#: What each row the table holds says of itself, written by a run step into #held.
HELD = ("document.getElementById('held').textContent = JSON.stringify(findingsRendered.map(function (f) {"
        " return { id: f.identifier, time: findingTime(f), source: srcKey(f), badge: SRC_META[srcKey(f)].label,"
        " occurrence: f.occurrence, key: findingDisplayKey(f) }; }));")


@pytest.fixture
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    as_plain_program(app)
    return app


def _record(*findings, framework="hermes", agent=""):
    """Each finding in an audit record of its own (its own tool call), as the guard writes it."""
    audit = load_blackbox("audit")
    for n, finding in enumerate(findings):
        detail = {"session_id": "s1", "tool_name": "web_fetch", "tool_call_id": f"c-{finding['identifier']}-{n}"}
        if agent:
            detail["agent"] = agent
        audit.record(event="pre_tool_call", detail=detail,
                     findings=[{"category": "ioc", "severity": "high", "source": "public", "framework": framework, **finding}])


def _page_answers(v1, want):
    """The real v1 answers to the requests the table makes for *want* rows, in order: [(path, JSON answer), ...]."""
    answers, cursor, held = [], None, 0
    while True:
        path = f"/api/v1/findings?limit={min(200, want - held)}" + (f"&cursor={cursor}" if cursor else "")
        answer = v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})
        assert answer.status_code == 200, answer.text
        body = answer.json()
        answers.append((path, body))
        held += len(body["items"])
        cursor = body.get("next_cursor")
        if not cursor or held >= want:
            return answers


#: One read of the table, as the poll makes it (a failed read draws nothing; the next poll tries again).
LOAD = "loadFindings().catch(function () {})"


def _table(tmp_path, answers, setup=(), run=(), sandbox=False, sequence=None):
    """The table after *setup*, one loadFindings() and *run*, answered by *answers* ([[path prefix, JSON], ...]) and,
    in turn, *sequence* ({path prefix: [JSON, ...]})."""
    fixture = tmp_path / "findings.json"
    prelude = PRELUDE + ("\nwindow.__bbSandbox = true;" if sandbox else "")
    fixture.write_text(json.dumps({
        "scripts": [], "answers": [list(pair) for pair in answers],
        "sequence": {prefix: [[200, body] for body in bodies] for prefix, bodies in (sequence or {}).items()},
        "index": {"file": str(STATIC / "index.html"), "blocks": BLOCKS, "prelude": prelude},
        "elements": ELEMENTS, "run": [*setup, LOAD, *run, HELD],
        "show": ["findings-body", "stat-findings", "stat-findings-meta", "findings-shown", "findings-more", "toasts", "held",
                 "findings-onboarding"]}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    assert not any(path.startswith("/api/findings") for path in drawn["fetched"]), drawn["fetched"]   # the old route
    drawn["held"] = json.loads(drawn["shown"]["held"]["text"] or "[]")
    return drawn


def test_the_table_draws_each_v1_finding(v1, tmp_path):
    _record({"identifier": "ioc:domain:ai.example", "title": "an AI reviewer's flag", "source": "llm", "severity": "medium"})
    _record({"identifier": "secret:aws-key", "title": "an AWS key", "source": "secret", "severity": "critical",
             "category": "secret"}, framework="openclaw", agent="research")
    answers = _page_answers(v1, 10)
    items = answers[0][1]["items"]
    drawn = _table(tmp_path, answers)
    assert [path for path in drawn["fetched"] if path.startswith("/api/v1/findings")] == ["/api/v1/findings?limit=10"]
    body = drawn["shown"]["findings-body"]["text"]
    for title in ("an AI reviewer&#39;s flag", "an AWS key"):
        assert title in body or title.replace("&#39;", "'") in body
    assert '<span class="pill critical">critical</span>' in body and '<span class="pill medium">medium</span>' in body
    assert "OpenClaw / research" in body and ">Hermes<" in body
    assert body.count('<div class="au-time-date">Today</div>') == 2   # the time, from at
    by_id = {row["id"]: row for row in drawn["held"]}
    assert (by_id["ioc:domain:ai.example"]["source"], by_id["ioc:domain:ai.example"]["badge"]) == ("llm", "AI review")
    assert (by_id["secret:aws-key"]["source"], by_id["secret:aws-key"]["badge"]) == ("secret", "secret")
    for item in items:
        held = by_id[item["id"]]
        assert held["time"] == pytest.approx(item["at"] * 1000) and held["occurrence"] == item["occurrence"] != ""
    assert drawn["shown"]["stat-findings"]["text"] == "2" and drawn["shown"]["stat-findings-meta"]["text"] == "1 critical"
    assert drawn["shown"]["findings-shown"]["text"] == "Showing 2 of 2"


def test_rows_sharing_a_key_are_one_row_the_highest_rank(v1, tmp_path):
    _record({"identifier": "ioc:domain:one.example", "title": "one threat"})
    path, body = _page_answers(v1, 10)[0]
    real, = body["items"]
    lower = {**real, "id": "ioc:domain:lower.example", "rank": real["rank"] - 1, "occurrence": "b" * 32}
    other = {**real, "id": "ioc:domain:other.example", "key": real["key"] + "-other", "occurrence": "c" * 32}
    drawn = _table(tmp_path, [(path, {**body, "items": [lower, real, other], "total": 3})])
    assert [row["id"] for row in drawn["held"]] == ["ioc:domain:one.example", "ioc:domain:other.example"]
    assert drawn["shown"]["findings-shown"]["text"] == "Showing 2 of 2"   # the duplicate is not counted as a threat


def test_the_table_pages_past_200_with_the_cursor_up_to_what_it_shows(v1, tmp_path):
    _record(*({"identifier": f"ioc:domain:n{n}.example", "title": f"threat {n}"} for n in range(230)))
    answers = _page_answers(v1, 210)
    drawn = _table(tmp_path, answers, setup=["findingsLoaded = 210"])
    asked = [path for path in drawn["fetched"] if path.startswith("/api/v1/findings")]
    assert asked == ["/api/v1/findings?limit=200", "/api/v1/findings?limit=10&cursor=200"]
    assert len(drawn["held"]) == 210 and len({row["id"] for row in drawn["held"]}) == 210
    assert drawn["shown"]["findings-shown"]["text"] == "Showing 210 of 230"


def test_the_table_stops_when_the_engine_has_no_next_page(v1, tmp_path):
    _record(*({"identifier": f"ioc:domain:m{n}.example", "title": f"threat {n}"} for n in range(205)))
    answers = _page_answers(v1, 500)
    drawn = _table(tmp_path, answers, setup=["findingsLoaded = FINDINGS_MAX"])
    asked = [path for path in drawn["fetched"] if path.startswith("/api/v1/findings")]
    assert asked == ["/api/v1/findings?limit=200", "/api/v1/findings?limit=200&cursor=200"]   # a page holds 200 at most
    assert len(drawn["held"]) == 205 and drawn["shown"]["findings-shown"]["text"] == "Showing 205 of 205"


def test_load_more_shows_ten_more_and_the_next_poll_keeps_them(v1, tmp_path):
    """The person's "Load more" survives the 4 s poll: the poll reads as many rows as are shown, never back to 10."""
    _record(*({"identifier": f"ioc:domain:l{n}.example", "title": f"threat {n}"} for n in range(25)))
    answers = _page_answers(v1, 10) + _page_answers(v1, 20)
    drawn = _table(tmp_path, answers, run=["document.getElementById('findings-more').click()", LOAD])
    asked = [path for path in drawn["fetched"] if path.startswith("/api/v1/findings")]
    assert asked[-2:] == ["/api/v1/findings?limit=20", "/api/v1/findings?limit=20"], asked
    assert len(drawn["held"]) == 20 and drawn["shown"]["findings-shown"]["text"] == "Showing 20 of 25"


def test_showing_n_of_m_counts_m_from_the_total(v1, tmp_path):
    _record(*({"identifier": f"ioc:domain:t{n}.example", "title": f"threat {n}"} for n in range(12)))
    drawn = _table(tmp_path, _page_answers(v1, 10))
    assert len(drawn["held"]) == 10 and drawn["shown"]["findings-shown"]["text"] == "Showing 10 of 12"
    assert drawn["shown"]["stat-findings"]["text"] == "12"


def test_the_severity_sort_ranks_by_severity_newest_first_within_one(v1, tmp_path):
    _record({"identifier": "ioc:domain:low-old.example", "severity": "low"},
            {"identifier": "ioc:domain:crit.example", "severity": "critical"},
            {"identifier": "ioc:domain:low-new.example", "severity": "low"})
    answers = _page_answers(v1, 10)
    newest = [item["id"] for item in answers[0][1]["items"]]
    drawn = _table(tmp_path, answers)
    assert [row["id"] for row in drawn["held"]] == newest   # "Newest": the engine's order
    drawn = _table(tmp_path, answers, run=['findingsSort = "severity"; renderFindings()'])
    lows = [ident for ident in newest if "low" in ident]
    assert [row["id"] for row in drawn["held"]] == ["ioc:domain:crit.example", *lows]


def test_in_sandbox_mode_the_table_draws_no_sandbox_test(v1, tmp_path):
    _record({"identifier": "ioc:domain:real.example", "title": "a real one"})
    test_row = {"identifier": "ioc:domain:test.example", "title": "a sandbox test", "severity": "high", "category": "ioc",
                "ts": 1, "display_key": "sandbox-key", "display_rank": 99}
    sandbox = {"sandbox": True, "findings": [test_row], "audit": [], "local": {"sessions": [], "threatCount": 1}}
    drawn = _table(tmp_path, [*_page_answers(v1, 10), ("/api/playground/local", sandbox)], sandbox=True,
                   run=["document.getElementById('toasts').textContent += '|' + (sandboxLocal && sandboxLocal.sandbox)"])
    assert "/api/playground/local" in drawn["fetched"]   # the Local tab's read stays
    assert drawn["shown"]["toasts"]["text"] == "|true"
    assert [row["id"] for row in drawn["held"]] == ["ioc:domain:real.example"]
    body = drawn["shown"]["findings-body"]["text"]
    assert "a sandbox test" not in body and "SANDBOX" not in body
    assert drawn["shown"]["findings-shown"]["text"] == "Showing 1 of 1"


def test_a_new_finding_on_the_next_poll_alerts_once(v1, tmp_path):
    """The first read is the baseline (nothing alerts); the poll after it alerts the one new finding only."""
    _record({"identifier": "ioc:domain:first.example"})
    (path, before), = _page_answers(v1, 10)
    _record({"identifier": "ioc:domain:second.example"})
    (_path, after), = _page_answers(v1, 10)
    drawn = _table(tmp_path, [], sequence={path: [before, after]}, run=[LOAD])
    assert drawn["shown"]["toasts"]["text"] == json.dumps(["ioc:domain:second.example"], separators=(",", ":"))
    assert [row["id"] for row in drawn["held"]] == [item["id"] for item in after["items"]]
