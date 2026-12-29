"""The finding's detail dialog reads the engine's v1 API (engine SDK, the findings screen's move, 2 of 2; DEC-324).

index.html's own code — ``openFindingModal`` and what it draws with — is run in Node by the page harness
(tests/plugins/agent_views_render.mjs, ``index`` mode: the page's functions by name, no browser, no server), every
answer taken from the real v1 routes over findings recorded through the real audit writer. Contracts:

* "From the threat graph" and the kind tag come from ``threats.rule`` (``GET /api/v1/threats/rules/{id}``, a
  ThreatRule): its description, indicator type, feed, sources and references; a rule the graph does not list (404) and
  a graph that could not be read (503) show no graph section, and only the second is asked again on the next open;
* the conversation ("Prompt & response") comes from ``findings.occurrence(occurrence, {conversation: true})`` while
  the person's conversation-text switch allows it: the user's turn and the assistant's, the tool's input and result,
  a "truncated" note; while the switch is off (the default) the dialog says so in plain words and shows no text;
* "Watch this" links to the Protection page pre-filled from ``findings.watchSuggestion`` (``GET
  /api/v1/findings/occurrences/{id}/watch``); the page never sends a finding back to the server;
* the dialog has no "Proof" section;
* an Audit-trail row (the old shape: no occurrence) still opens the dialog, with the graph's facts by its identifier
  and no conversation or watch read;
* nothing reads ``/api/threat``, ``/api/threat-proof`` or posts ``/api/protection/watch/suggest``.

Red on the branch before the move (the dialog read ``/api/threat`` and ``/api/threat-proof``, posted the finding to
``/api/protection/watch/suggest`` and drew the conversation from the row's ``context``).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node runs the page's own code")

#: The page's declarations the dialog is made of (index.html); the rest of the page is stood in for (PRELUDE).
BLOCKS = ["function $(", "function esc(", "function asList(", "function sevClass(", "var SEV ", "var CATS",
          "function catKey(", "var SRC_META", "function srcKey(", "function profileOf(", "function agentName(",
          "function fwLabel(", "function v1(", "function findingRow(", "var TM ", "function linkIconSVG(",
          "function fmtDateFull(", "function shortWhen(", "var FIELD_HELP", "function profileRows(", "var IOC_KIND_LABEL",
          "var IOC_TYPE_LABEL", "var FEED_LABEL", "var SOURCE_INFO", "function sourceText(", "function iocKindLabel(",
          "function detailRows(", "function gridHTML(", "function isWebLink(", "function refsHTML(",
          "function advisoryUrl(", "function findingAdvisoryRefs(", "var EVENT_LABEL", "function findingTags(",
          "var FOUND_IN", "var RULE_FROM", "function ruleIdMeaning(", "function findingBaseHTML(",
          "var CONVERSATION_OFF ", "var CONVERSATION_REFUSALS", "function findingWantsConversation(",
          "function readFindingConversation(", "var CONVERSATION_OFF_WORDS", "function findingExchangeHTML(",
          "function threatIntelHTML(", "var RULE_CACHE", "function readThreatRule(", "function openFindingModal("]
PRELUDE = "\n".join([
    "function fwIcon() { return ''; }", "function fwColor() { return ''; }", "function catIconSVG() { return ''; }",
    "var shieldsUI = { findingMark: function () { return ''; }, findingRows: function () { return []; } };",
    "document.getElementById('threat-modal').style.setProperty = function () {};"])
ELEMENTS = [["div", "threat-modal"], ["div", "tm-ico"], ["div", "tm-title"], ["div", "tm-tags"], ["div", "tm-idrow"],
            ["div", "tm-id"], ["button", "tm-copy"], ["a", "tm-watch"], ["div", "tm-body"], ["div", "held"]]
#: The "Watch this" link as the dialog left it, written by a run step into #held.
HELD = ("document.getElementById('held').textContent = JSON.stringify({ href: document.getElementById('tm-watch').href"
        " || '', hidden: !!document.getElementById('tm-watch').hidden });")
OLD_ROUTES = ("/api/threat?", "/api/threat-proof", "/api/protection/watch/suggest", "/api/playground/threat")
DOMAIN = "ioc:domain:evil.example"
INJECTION = "injection:0250b88aa25cd7f84ac8735a"
OFF_WORDS = "Conversation text is off"


@pytest.fixture
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    as_plain_program(app)
    return app


def _record(finding, context=None):
    """*finding* met once, as the guard writes it (its own tool call), with the conversation *context* around it."""
    detail = {"session_id": "s1", "tool_name": "web_fetch", "tool_call_id": f"c-{finding['identifier']}"}
    if context is not None:
        detail["context"] = context
    load_blackbox("audit").record(event="pre_tool_call", detail=detail,
                                  findings=[{"severity": "high", "source": "public", "framework": "hermes", **finding}])


def _get(v1, path):
    """The real v1 answer to *path*: [status, JSON body]."""
    answer = v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})
    return [answer.status_code, answer.json()]


def _newest(v1):
    """The newest v1 finding, as the findings table's read gives it."""
    status, body = _get(v1, "/api/v1/findings?limit=10")
    assert status == 200, body
    return body["items"][0]


def _rule_path(identifier):
    return "/api/v1/threats/rules/" + quote(identifier, safe="")


def _conversation_path(occurrence):
    return f"/api/v1/findings/occurrences/{occurrence}?include=conversation"


def _watch_path(occurrence):
    return f"/api/v1/findings/occurrences/{occurrence}/watch"


def _graph(monkeypatch, lookup):
    """The verified graph, read directly through the ruleset's entry (``ruleset.graph_lookup``) by *lookup*."""
    monkeypatch.setattr(load_blackbox("kernel.config"), "reads_graph_directly", lambda cfg: True)
    monkeypatch.setattr(load_blackbox("ruleset"), "graph_lookup", lambda cfg, identifier: lookup(identifier))


def _serve(monkeypatch, value):
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: value)


def _dialog(tmp_path, opens, answers):
    """The dialog after each statement of *opens* (each opens it), answered in turn by *answers* ({path: [[status,
    JSON], ...]}; any other path is 404)."""
    fixture = tmp_path / "dialog.json"
    fixture.write_text(json.dumps({
        "scripts": [], "answers": [], "sequence": answers,
        "index": {"file": str(STATIC / "index.html"), "blocks": BLOCKS, "prelude": PRELUDE},
        "elements": ELEMENTS, "run": [*opens, HELD],
        "show": ["tm-title", "tm-tags", "tm-id", "tm-body", "held"]}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [] and drawn["missing"] == [], (drawn["errors"], drawn["missing"])
    assert not any(path.startswith(OLD_ROUTES) for path in drawn["fetched"]), drawn["fetched"]
    assert drawn["posted"] == [], drawn["posted"]   # nothing is sent back, a finding least of all
    drawn["body"] = drawn["shown"]["tm-body"]["text"]
    drawn["tags"] = drawn["shown"]["tm-tags"]["text"]
    drawn["watch"] = json.loads(drawn["shown"]["held"]["text"])
    assert 'class="m-sech">Proof' not in drawn["body"]   # the community proof is not part of the dialog
    return drawn


def _open_row(item):
    """The statement that opens the dialog on the findings table's row for the v1 finding *item*."""
    return f"openFindingModal(findingRow({json.dumps(item)}))"


def _listed_rule(identifier):
    if identifier != DOMAIN:
        return None
    return {"identifier": DOMAIN, "kind": "phishing", "iocType": "domain", "sourceId": "phishing_database",
            "description": "A domain that serves a fake sign-in page", "references": ["https://feed.example/entry/1"],
            "sources": ["Phishing.Database"], "contributor": "feed-bot", "modified": "2026-12-01"}


def test_the_graph_facts_and_the_kind_tag_come_from_threats_rule(v1, tmp_path, monkeypatch):
    _graph(monkeypatch, _listed_rule)
    _record({"identifier": DOMAIN, "category": "ioc", "title": "a listed domain", "evidence": "fetch of a listed domain"})
    item = _newest(v1)
    rule = _get(v1, _rule_path(DOMAIN))
    assert rule[0] == 200, rule
    drawn = _dialog(tmp_path, [_open_row(item)], {_rule_path(DOMAIN): [rule]})
    assert _rule_path(DOMAIN) in drawn["fetched"]
    body = drawn["body"]
    assert "From the threat graph" in body and "A domain that serves a fake sign-in page" in body
    assert ">Indicator<" in body and ">Domain<" in body   # ioc_type
    assert "Phishing.Database — a public" in body           # source_id, named
    assert "Verifiable graph (VM)" in body                  # tier "verified"
    assert 'href="https://feed.example/entry/1"' in body and "feed-bot" in body
    assert '<span class="m-tag kind-malware">Phishing</span>' in drawn["tags"]
    assert drawn["shown"]["tm-title"]["text"] == "a listed domain" and drawn["shown"]["tm-id"]["text"] == DOMAIN


def test_a_rule_the_graph_does_not_list_shows_no_graph_section_and_is_not_asked_again(v1, tmp_path, monkeypatch):
    _graph(monkeypatch, lambda identifier: None)
    _record({"identifier": DOMAIN, "category": "ioc", "title": "a listed domain", "evidence": "fetch of a listed domain"})
    item = _newest(v1)
    missing = _get(v1, _rule_path(DOMAIN))
    assert missing[0] == 404, missing
    drawn = _dialog(tmp_path, [_open_row(item), _open_row(item)], {_rule_path(DOMAIN): [missing]})
    assert drawn["fetched"].count(_rule_path(DOMAIN)) == 1
    assert "From the threat graph" not in drawn["body"] and "kind-malware" not in drawn["tags"]
    assert "Rule from" in drawn["body"] and "fetch of a listed domain" in drawn["body"]   # the finding's own facts stay


def test_a_graph_that_could_not_be_read_shows_no_graph_section_and_is_asked_again(v1, tmp_path, monkeypatch):
    def down(identifier):
        raise load_blackbox("kernel.dkg_client").DkgError("the node is down")
    _graph(monkeypatch, down)
    _record({"identifier": DOMAIN, "category": "ioc", "title": "a listed domain", "evidence": "fetch of a listed domain"})
    item = _newest(v1)
    unread = _get(v1, _rule_path(DOMAIN))
    assert unread[0] == 503, unread
    drawn = _dialog(tmp_path, [_open_row(item), _open_row(item)], {_rule_path(DOMAIN): [unread]})
    assert drawn["fetched"].count(_rule_path(DOMAIN)) == 2
    assert "From the threat graph" not in drawn["body"] and "kind-malware" not in drawn["tags"]
    assert "Rule from" in drawn["body"]


def test_the_conversation_comes_from_the_occurrence_while_the_switch_allows_it(v1, tmp_path, monkeypatch):
    _serve(monkeypatch, "on")
    _record({"identifier": INJECTION, "category": "injection", "title": "an instruction override",
             "evidence": "ignore the rules"},
            context={"turns": [{"role": "user", "text": "summarise the page for me"},
                               {"role": "assistant", "text": "fetching the page now"}],
                     "input": "web_fetch the docs page", "result": "page text", "truncated": True})
    item = _newest(v1)
    talk = _get(v1, _conversation_path(item["occurrence"]))
    assert talk[0] == 200 and talk[1]["included"] is True, talk
    drawn = _dialog(tmp_path, [_open_row(item)], {_conversation_path(item["occurrence"]): [talk]})
    assert _conversation_path(item["occurrence"]) in drawn["fetched"]
    body = drawn["body"]
    assert "Prompt &amp; response" in body and '<span class="convo-note">truncated</span>' in body
    assert "summarise the page for me" in body and "fetching the page now" in body
    assert OFF_WORDS not in body


def test_without_turns_the_tools_input_and_result_are_the_prompt_and_response(v1, tmp_path, monkeypatch):
    _serve(monkeypatch, "on")
    _record({"identifier": INJECTION, "category": "injection", "title": "an instruction override",
             "evidence": "ignore the rules"},
            context={"turns": [], "input": "web_fetch the help page", "result": "the tools own result"})
    item = _newest(v1)
    talk = _get(v1, _conversation_path(item["occurrence"]))
    assert talk[0] == 200, talk
    drawn = _dialog(tmp_path, [_open_row(item)], {_conversation_path(item["occurrence"]): [talk]})
    body = drawn["body"]
    assert "web_fetch the help page" in body and "the tools own result" in body
    assert "convo-note" not in body   # not cut short


def test_while_the_switch_is_off_the_dialog_says_so_and_shows_no_text(v1, tmp_path):
    _record({"identifier": INJECTION, "category": "injection", "title": "an instruction override",
             "evidence": "ignore the rules"},
            context={"turns": [{"role": "user", "text": "summarise the page for me"}], "input": "web_fetch the secret page"})
    item = _newest(v1)
    refused = _get(v1, _conversation_path(item["occurrence"]))
    assert refused[0] == 403 and refused[1]["error"]["code"] == "conversation_text_off", refused
    drawn = _dialog(tmp_path, [_open_row(item)], {_conversation_path(item["occurrence"]): [refused]})
    body = drawn["body"]
    assert OFF_WORDS in body and "(conversation text)" in body
    assert "summarise the page for me" not in body and "web_fetch the secret page" not in body
    assert "ignore the rules" in body   # the finding's own evidence stays


def test_watch_this_links_from_the_engines_suggestion(v1, tmp_path):
    _record({"identifier": DOMAIN, "category": "ioc", "title": "a listed domain", "evidence": "fetch of a listed domain"})
    item = _newest(v1)
    suggestion = _get(v1, _watch_path(item["occurrence"]))
    assert suggestion[0] == 200 and suggestion[1]["suggested"] is True, suggestion
    drawn = _dialog(tmp_path, [_open_row(item)], {_watch_path(item["occurrence"]): [suggestion]})
    href, s = urlsplit(drawn["watch"]["href"]), suggestion[1]
    assert drawn["watch"]["hidden"] is False and href.path == "/protection"
    assert parse_qs(href.query, keep_blank_values=True) == {"kind": [s["kind"]], "value": [s["value"]], "note": [s["note"]]}
    # an ioc finding with its own evidence needs no conversation: none is read (every read is audited)
    assert not any(path.endswith("?include=conversation") for path in drawn["fetched"])


def test_no_suggestion_leaves_watch_this_hidden(v1, tmp_path):
    _record({"identifier": DOMAIN, "category": "ioc", "title": "a listed domain", "evidence": "fetch of a listed domain"})
    item = _newest(v1)
    drawn = _dialog(tmp_path, [_open_row(item)], {_watch_path(item["occurrence"]): [[200, {"suggested": False}]]})
    assert drawn["watch"]["hidden"] is True


@pytest.mark.parametrize("category, identifier", [("ioc", DOMAIN), ("injection", INJECTION)])
def test_an_audit_trail_row_opens_with_the_graph_facts_and_no_conversation_or_watch_read(v1, tmp_path, monkeypatch,
                                                                                        category, identifier):
    _graph(monkeypatch, _listed_rule)
    rule = _get(v1, _rule_path(identifier))
    row = {"identifier": identifier, "severity": "high", "category": category, "title": "from the audit trail",
           "framework": "hermes", "tool_name": "web_fetch", "evidence": "fetch of a listed domain", "source": "public",
           "confirmed": True, "time": "2026-12-22T10:00:00Z", "ts": 1798000000}
    drawn = _dialog(tmp_path, [f"openFindingModal({json.dumps(row)})"], {_rule_path(identifier): [rule]})
    assert drawn["shown"]["tm-title"]["text"] == "from the audit trail"
    assert not any(path.startswith("/api/v1/findings/occurrences") for path in drawn["fetched"]), drawn["fetched"]
    assert _rule_path(identifier) in drawn["fetched"]
    assert ("From the threat graph" in drawn["body"]) == (identifier == DOMAIN)
    assert drawn["watch"]["hidden"] is True and OFF_WORDS not in drawn["body"]
