"""The helpers DEC-290's read stands on (the engine owner's review of S3, the audit and agent_hooks packages). Contracts:

* ``audit.record_strict`` writes ONE row shape with ``_record`` (``iso``, ``workspace``, ``event``, the detail
  redacted), so a read's row shows in the activity views; it answers False — never raises — for a detail that can not
  be written (an object JSON can not encode, a write that fails);
* ``audit.finding_by_occurrence`` hands out a copy: changing it never changes what the next reader gets;
* ``agent_hooks.process_facts.arguments`` is bounded: at most 64 words of at most 1 KiB, with a "…(+N more)" marker.
"""

from __future__ import annotations

import json

from _blackbox_loader import load_blackbox


def _audit_rows():
    home = load_blackbox("kernel.constants").blackbox_home()
    return [json.loads(line) for line in (home / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def test_the_strict_row_is_the_same_shape_as_every_audit_row_with_its_detail_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    audit = load_blackbox("audit")
    secret = "sk-live-" + "abcdef" + "0123456789" + "abcdef"   # made up, and in pieces: a secret scan reads it whole as real
    assert audit.record_strict("sdk.conversation_read", {"program": "/usr/bin/python3", "arguments": f"token={secret}"}) is True
    (row,) = _audit_rows()
    assert {"ts", "iso", "event", "workspace", "detail"} <= set(row) and row["event"] == "sdk.conversation_read"
    assert secret not in json.dumps(row)


import pytest


@pytest.mark.parametrize("failure", [OSError("disk full"), TypeError("not JSON"), ValueError("bad value")])
def test_a_row_that_can_not_be_written_answers_false_never_raises(tmp_path, monkeypatch, failure):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    audit = load_blackbox("audit")

    def fails(*_args):
        raise failure
    monkeypatch.setattr(load_blackbox("audit.log_store"), "_append_jsonl", fails)
    assert audit.record_strict("sdk.conversation_read", {"what": "x"}) is False


def test_an_occurrence_is_handed_out_as_a_copy(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": "s", "context": {"turns": [{"role": "user", "text": "hi"}]}},
                 findings=[{"identifier": "urn:x", "category": "ioc", "severity": "high", "title": "t", "evidence": "e"}])
    occurrence = audit.read_findings(limit=1)[0]["occurrence"]
    first = audit.finding_by_occurrence(occurrence)
    first["identifier"] = "changed"
    first["context"]["turns"].append({"role": "user", "text": "added"})
    again = audit.finding_by_occurrence(occurrence)
    assert again["identifier"] == "urn:x" and len(again["context"]["turns"]) == 1


def test_a_programs_arguments_are_bounded(monkeypatch):
    facts = load_blackbox("agent_hooks.process_facts")
    monkeypatch.setattr(facts.platform, "process_argv", lambda _pid: [f"w{n}" + "x" * 2000 for n in range(100)])
    words = facts.arguments(4242)
    assert len(words) == facts.MAX_ARGUMENT_WORDS + 1 and words[-1] == "…(+36 more)"
    assert all(len(word) <= facts.MAX_ARGUMENT_CHARS for word in words)
