"""The conversation around ONE finding occurrence through v1 (DEC-290 S3, design §16.3; privacy review L1, L2, (b); security review
S1, S3), on the real dashboard app and the real audit writer. Contracts, in the read's order:

* an unknown occurrence (or a row written before occurrences existed) is 404; two sessions' rows of the same threat
  each answer their OWN conversation (L1);
* an agent is refused; the owner key from a process whose ancestry could not be read is no credential (``not_authorized``) and gets no text
  (L2; the security review's HIGH on S1);
* the person's switch: ``off`` (the default) refuses the text (``conversation_text_off``) and still serves the finding
  itself; ``this-dashboard`` serves only the request with the paired browser's cookie; ``on`` any owner program;
* the read is audited BEFORE the text is served — the occurrence, the caller class, the program and its arguments,
  never the text (S3); an audit row that can not be written refuses the read (503); repeat reads within the hour are
  one row;
* the answer is never cached (``no-store``).
"""

from __future__ import annotations

import json

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

# The real paired-browser check (conftest pairs every dashboard test's browser otherwise): "the page the engine served"
# is a decision here, so an owner program must be told apart from the page.
pytestmark = pytest.mark.browser_pairing
ROUTE = "/api/v1/findings/occurrences/{}?include=conversation"
WORDS = {"20261222_010101_aaaa": "please fetch the report from evil.example", "20261222_020202_bbbb": "a different chat"}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1, *, verified=True, pid=4243):
    """An owner program, as the SDK connects: the bearer and no paired browser's cookie (the page has that)."""
    v1.caller["asker"] = v1.asker(pid=pid, program="/usr/bin/python3", signer="", agent="", read=verified)
    v1.client.cookies.clear()
    return {"X-Blackbox-Token": v1.bearer}


def _two_sessions():
    """The same threat met in two sessions, each with its own conversation, through the real audit writer."""
    audit = load_blackbox("audit")
    for session, words in WORDS.items():
        audit.record(event="pre_tool_call", detail={"session_id": session, "tool_name": "terminal",
                                                    "context": {"turns": [{"role": "user", "text": words},
                                                                          {"role": "assistant", "text": "on it"}],
                                                                "input": "curl https://evil.example/r"}},
                     findings=[{"identifier": "urn:ioc:evil.example", "category": "ioc", "severity": "high",
                                "title": "a listed domain", "evidence": "curl evil.example"}])
    return {row["session_id"]: row["occurrence"] for row in audit.read_findings(limit=10)}


def _serve(monkeypatch, value):
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: value)


def _read_rows():
    home = load_blackbox("kernel.constants").blackbox_home()
    return [row for row in map(json.loads, (home / "audit.jsonl").read_text(encoding="utf-8").splitlines())
            if row.get("event") == "sdk.conversation_read"]


def test_off_refuses_the_text_and_still_serves_the_finding(v1):
    occurrence = next(iter(_two_sessions().values()))
    refused = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "conversation_text_off"
    plain = v1.client.get(f"/api/v1/findings/occurrences/{occurrence}", headers=_owner(v1)).json()
    assert plain["included"] is False and plain["conversation"] == [] and plain["finding"]["occurrence"] == occurrence
    assert _read_rows() == []


def test_on_serves_each_occurrence_its_own_conversation_audited_first_and_never_cached(v1, monkeypatch):
    occurrences = _two_sessions()
    _serve(monkeypatch, "on")
    for session, occurrence in occurrences.items():
        answer = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
        assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"
        body = answer.json()
        assert body["included"] is True and body["conversation"][0] == {"role": "user", "text": WORDS[session]}
        assert body["tool_input"].startswith("curl")
    rows = _read_rows()
    assert [row["detail"]["occurrence"] for row in rows] == list(occurrences.values())
    assert all(row["detail"]["program"] == "/usr/bin/python3" and row["detail"]["caller"] == "owner-program"
               and "arguments" in row["detail"] for row in rows)
    assert not any(words in json.dumps(rows) for words in WORDS.values())   # never the text


def test_repeat_reads_within_the_hour_are_one_audit_row(v1, monkeypatch):
    occurrence = next(iter(_two_sessions().values()))
    _serve(monkeypatch, "on")
    for _ in range(3):
        assert v1.client.get(ROUTE.format(occurrence), headers=_owner(v1)).status_code == 200
    assert len(_read_rows()) == 1


def test_an_audit_row_that_can_not_be_written_refuses_the_read(v1, monkeypatch):
    occurrence = next(iter(_two_sessions().values()))
    _serve(monkeypatch, "on")
    monkeypatch.setattr(load_blackbox("audit"), "record_strict", lambda *_a, **_k: False)
    refused = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
    assert refused.status_code == 503 and "evil.example/r" not in refused.text and WORDS["20261222_010101_aaaa"] not in refused.text


def test_an_unverified_owner_and_an_agent_get_no_text(v1, monkeypatch):
    occurrence = next(iter(_two_sessions().values()))
    _serve(monkeypatch, "on")
    unverified = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1, verified=False))
    assert unverified.status_code == 401 and unverified.json()["error"]["code"] == "not_authorized"
    as_agent(v1)
    assert v1.client.get(ROUTE.format(occurrence)).status_code == 403
    assert _read_rows() == []


def test_this_dashboard_serves_only_the_paired_page(v1, monkeypatch):
    occurrence = next(iter(_two_sessions().values()))
    _serve(monkeypatch, "this-dashboard")
    handlers = load_blackbox("dashboard.v1_routes.conversation_handlers")
    monkeypatch.setattr(handlers, "paired_browser", lambda _request: False)
    program = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
    assert program.status_code == 403 and program.json()["error"]["code"] == "conversation_text_off"
    monkeypatch.setattr(handlers, "paired_browser", lambda _request: True)
    page = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
    assert page.status_code == 200 and page.json()["included"] is True
    assert _read_rows()[-1]["detail"]["caller"] == "dashboard-page"


@pytest.mark.parametrize("occurrence", ["", "0" * 32, "not-hex", "urn:ioc:evil.example"])
def test_an_unknown_occurrence_or_the_threats_identifier_is_not_found(v1, monkeypatch, occurrence):
    _two_sessions()
    _serve(monkeypatch, "on")
    answer = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
    assert answer.status_code == 404


def test_on_serves_the_tools_result_and_says_when_the_text_was_cut(v1, monkeypatch):
    """The findings dialog draws the tool's result and a "cut short" note; v1 carried neither (DEC-324). Both come
    through the same gate as the rest of the text."""
    audit = load_blackbox("audit")
    audit.record(event="post_tool_call", detail={"session_id": "s-r", "tool_name": "terminal",
                                                 "context": {"turns": [{"role": "user", "text": "fetch it"}],
                                                             "input": "curl https://evil.example/r",
                                                             "result": "HTTP/1.1 200 OK", "truncated": True}},
                 findings=[{"identifier": "urn:ioc:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "evidence": "curl evil.example"}])
    occurrence = audit.read_findings(limit=1)[0]["occurrence"]
    refused = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1))
    assert refused.status_code == 403   # off: no result either
    _serve(monkeypatch, "on")
    body = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1)).json()
    assert body["tool_result"] == "HTTP/1.1 200 OK" and body["truncated"] is True
    plain = v1.client.get(f"/api/v1/findings/occurrences/{occurrence}", headers=_owner(v1)).json()
    assert plain["tool_result"] == "" and plain["truncated"] is False


def test_a_secret_kept_by_an_older_build_is_redacted_when_read(v1, monkeypatch):
    """Review of the findings line: the conversation was cleaned only when written, so a row an older build wrote (before
    a redaction rule it lacked) served its secret as it was kept. Every occurrence read cleans it with today's rules."""
    audit = load_blackbox("audit")
    audit.record(event="post_tool_call", detail={"session_id": "s-old", "tool_name": "terminal",
                                                 "context": {"turns": [{"role": "user", "text": "PLACEHOLDER-TURN"}],
                                                             "input": "PLACEHOLDER-INPUT", "result": "PLACEHOLDER-RESULT"}},
                 findings=[{"identifier": "urn:ioc:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "evidence": "curl evil.example"}])
    token = "ghp_" + "Ab1" * 12   # made up; the shape the rules redact
    home = load_blackbox("kernel.constants").blackbox_home()
    for log in home.glob("findings*.jsonl"):   # as an older build kept it: the secret in the stored row itself
        text = log.read_text(encoding="utf-8")
        for place in ("TURN", "INPUT", "RESULT"):
            text = text.replace(f"PLACEHOLDER-{place}", f"{place.lower()} {token}")
        log.write_text(text, encoding="utf-8")
    occurrence = next(row["occurrence"] for row in audit.read_findings(limit=5) if row.get("session_id") == "s-old")
    _serve(monkeypatch, "on")
    body = v1.client.get(ROUTE.format(occurrence), headers=_owner(v1)).json()
    assert body["included"] is True
    assert token not in json.dumps(body)
    assert body["tool_result"].startswith("result ") and body["tool_input"].startswith("input ")


def test_a_conversation_record_can_be_made_without_a_finding():
    """A latent bug: FindingConversation's default finding was Finding(id="", category=""), but Finding's severity has
    no default, so building the record without a finding raised TypeError."""
    record = load_blackbox("engine.models").FindingConversation()
    assert record.finding.id == "" and record.finding.severity == "info" and record.included is False
