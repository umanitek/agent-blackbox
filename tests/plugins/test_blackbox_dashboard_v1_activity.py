"""The activity trail through v1, owner only (engine SDK; the companion app's Activity screen).

The companion app's Activity screen read the old ``GET /api/audit`` (``audit.read_audit``: every audit row whole, its
tool arguments, results and conversation snapshot included). Contracts of ``GET /api/v1/activity``
(``activity.recent``):
- the owner reads the same trail, newest first, from the same reader (``audit.read_audit``), a page at a time, and
  the page's ``total`` is the reader's own count (``audit.count_audit``), as the old route's;
- each entry holds only when, which event, which agent, the tool, its call id, the hook's decision, how many findings
  and each finding's title — never a prompt, a tool's input or output, a command or a file's contents;
- a tool name and a finding title pass through the audit redactor on the way out, also for a row written without it;
- an agent, and any program without the owner key, is refused;
- both clients read a page of it (``bb.activity.list``), its total and each entry's findings included.
Red on the branch before the route existed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"
ENTRY_FIELDS = {"at", "event", "agent", "tool", "tool_call_id", "decision", "finding_count", "findings"}
COMMAND = "cat ~/notes/plan.txt | grep launch-codes"
PROMPT = "please summarise my private plan"
#: Secret-shaped test values, built so no scanner reads them as real ones.
TOKEN = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"
ACCESS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1, **query):
    as_plain_program(v1)
    return v1.client.get("/api/v1/activity", params=query, headers={"X-Blackbox-Token": v1.bearer})


def _trail():
    """A session's trail: a model request, a tool call, and a tool call Blackbox flagged (newest last)."""
    audit = load_blackbox("audit")
    audit.record(event="pre_api_request", detail={"session_id": "s1", "model": "m", "prompt": PROMPT})
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "tool_call_id": "tc-1",
                                                "args": {"command": COMMAND}, "decision": "allow"})
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "tool_call_id": "tc-2",
                                                "args": {"command": COMMAND}, "decision": "block"},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain"}])
    return audit


def test_the_owner_reads_the_trail_newest_first_with_its_total(v1):
    audit = _trail()
    answer = _owner(v1, limit=50)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["total"] == audit.count_audit() == len(audit.read_audit(limit=1000))
    assert body["next_cursor"] is None
    events = [(item["event"], item["tool_call_id"]) for item in body["items"]]
    assert events == [(row.get("event"), str((row.get("detail") or {}).get("tool_call_id") or ""))
                      for row in audit.read_audit(limit=50)]   # the same reader, the same order
    flagged = next(item for item in body["items"] if item["event"] == "pre_tool_call" and item["tool_call_id"] == "tc-2")
    assert flagged == {"at": flagged["at"], "event": "pre_tool_call", "agent": "hermes", "tool": "terminal",
                       "tool_call_id": "tc-2", "decision": "block", "finding_count": 1,
                       "findings": [{"title": "a listed domain"}]}
    assert flagged["at"] > 0


def test_a_page_at_a_time(v1):
    _trail()
    first = _owner(v1, limit=2).json()
    assert len(first["items"]) == 2 and first["next_cursor"] == "2"
    rest = _owner(v1, limit=50, cursor=first["next_cursor"]).json()
    assert len(first["items"]) + len(rest["items"]) == first["total"] and rest["next_cursor"] is None
    assert _owner(v1, limit="many").status_code == 400


def test_an_entry_holds_no_prompt_command_input_or_output(v1):
    row = dict(event="post_tool_call", detail={"session_id": "s1", "tool_name": "read_file", "tool_call_id": "tc-3",
                                                 "args": {"path": "/tmp/notes.txt"}, "result": "the file's text",
                                                 "context": {"turns": [{"role": "user", "text": PROMPT}],
                                                             "input": COMMAND}})
    _trail()   # and a row an older Blackbox wrote, with the tool's output in it (BB-318)
    with open(v1.home / "audit.jsonl", "a", encoding="utf-8") as log:
        log.write(json.dumps({"ts": 1_800_000_000.0, **row}) + "\n")
    answer = _owner(v1, limit=50)
    for item in answer.json()["items"]:
        assert set(item) == ENTRY_FIELDS
    for words in (COMMAND, PROMPT, "/tmp/notes.txt", "the file's text", "launch-codes"):
        assert words not in answer.text


def test_a_tool_name_and_a_finding_title_come_out_redacted(v1):
    """Written straight to the log (not through ``audit.record``'s redactor): the v1 read redacts them itself."""
    row = {"ts": 1_800_000_000.0, "event": "pre_tool_call", "framework": "claude-code",
           "detail": {"tool_name": f"mcp__x__{TOKEN}", "tool_call_id": "tc-9", "decision": "flag"},
           "findingCount": 1, "findings": [{"identifier": "secret:aws", "title": f"key {ACCESS_KEY} in a command"}]}
    log = v1.home / "audit.claude-code.jsonl"
    log.write_text(json.dumps(row) + "\n", encoding="utf-8")
    answer = _owner(v1, limit=50)
    assert answer.status_code == 200, answer.text
    assert TOKEN not in answer.text and ACCESS_KEY not in answer.text
    item = next(item for item in answer.json()["items"] if item["tool_call_id"] == "tc-9")
    assert item["agent"] == "claude-code" and item["tool"].startswith("mcp__x__[REDACTED")
    assert item["findings"] == [{"title": item["findings"][0]["title"]}] and "[REDACTED" in item["findings"][0]["title"]


def test_an_agent_and_a_program_without_the_owner_key_are_refused(v1):
    _trail()
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.get("/api/v1/activity").status_code == 403
    as_plain_program(v1)
    assert v1.client.get("/api/v1/activity").status_code in (401, 403)


_PAGE = {"items": [{"at": 1.5, "event": "pre_tool_call", "agent": "codex", "tool": "shell", "tool_call_id": "c-1",
                    "decision": "block", "finding_count": 2, "findings": [{"title": "one"}, {"title": "two"}]},
                   {"at": 1.0, "event": "session_start"}],
         "next_cursor": "2", "total": 7}


class _Stub:
    """A connection that answers every request with :data:`_PAGE` and keeps what was asked."""

    def __init__(self):
        self.asked = []

    def request(self, method, path, **request):
        from blackbox.transport import Answer
        self.asked.append((method, path, request.get("query")))
        return Answer(200, json.loads(json.dumps(_PAGE)))


def test_the_python_client_reads_a_page_of_activity():
    from blackbox import models, namespaces
    stub = _Stub()
    page = namespaces.Activity(stub).list(limit=2)
    assert stub.asked == [("GET", "/api/v1/activity", {"limit": "2"})]
    assert page.total == 7 and page.next_cursor == "2"
    first, second = page.items
    assert isinstance(first, models.ActivityEntry) and first.finding_count == 2
    assert [finding.title for finding in first.findings] == ["one", "two"] and first.tool_call_id == "c-1"
    assert second.event == "session_start" and second.findings == () and second.finding_count == 0


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_reads_a_page_of_activity():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'namespaces.js').as_uri())});
      const asked = [];
      const stub = {{ request: async (method, path, options) => {{ asked.push([method, path, options.query]);
        return {{ status: 200, body: {json.dumps(_PAGE)}, requestId: "r" }}; }} }};
      const page = await new ns.Activity(stub).list({{ limit: 2 }});
      console.log(JSON.stringify({{ asked, total: page.total, next: page.nextCursor, items: page.items }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["asked"] == [["GET", "/api/v1/activity", {"limit": "2"}]]
    assert shown["total"] == 7 and shown["next"] == "2"
    first, second = shown["items"]
    assert first["finding_count"] == 2 and [each["title"] for each in first["findings"]] == ["one", "two"]
    assert second == {"at": 1.0, "event": "session_start", "agent": "", "tool": "", "tool_call_id": "", "decision": "",
                      "finding_count": 0, "findings": []}
