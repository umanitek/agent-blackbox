"""The audit keeps what Blackbox decided when the call held a seed phrase (BB-243).

The audit reads a row's text values together, so a seed phrase handed over in pieces is blanked whole. The row's
``decision`` follows the call's arguments, and "flag", "ask" and "allow" are words of the seed list: the phrase ran on
into the decision and the row kept ``[REDACTED_SEED_PHRASE]`` for it. A tool's name ("write", "edit") had the same
fate beside a phrase. Contracts, on the row the real hook wrote and the real reader read back: Blackbox's own words
are kept; every word of the phrase is still gone, also when an agent's own argument is called "decision".
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.agent_hooks.protect import events
from plugins.blackbox.kernel import crypto_secrets
from plugins.blackbox.kernel.crypto_secrets import seed_phrase

MARKER = crypto_secrets.SEED_PHRASE_MARKER


def _phrase() -> list[str]:
    """Twelve list words with a right checksum, made here (no phrase in the repo) and holding none of the words under test."""
    words = seed_phrase.WORDLIST_FILE.read_text(encoding="ascii").split()
    entropy = hashlib.sha256(b"blackbox audit decision test").digest()[:16]
    bits = int.from_bytes(entropy, "big") << 4 | hashlib.sha256(entropy).digest()[0] >> 4
    return [words[(bits >> (11 * place)) & 2047] for place in reversed(range(12))]


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))


def _stored() -> str:
    """Every log line written, as stored."""
    return "".join(path.read_text(encoding="utf-8") for path in Path(os.environ["BLACKBOX_HOME"]).rglob("*.jsonl"))


def _audit_detail() -> dict:
    """The detail of the last audit row, as stored."""
    log = Path(os.environ["BLACKBOX_HOME"]) / "audit.codex.jsonl"
    return json.loads(log.read_text(encoding="utf-8").splitlines()[-1])["detail"]


def test_a_seed_phrase_written_to_a_file_leaves_the_decision_in_the_stored_row(tmp_path):
    phrase = _phrase()
    events.record_event({"agent": "claude-code", "event": "pre_tool", "session_id": "s-1", "tool_name": "Write", "tool_call_id": "t-1",
                         "cwd": str(tmp_path), "args": {"file_path": str(tmp_path / "wallet.txt"), "content": " ".join(phrase)}})
    row = next(each for each in audit.read_audit(limit=20) if each["event"] == "pre_tool_call")
    assert (row["detail"]["decision"], row["detail"]["tool_name"]) == ("allow", "Write")
    assert MARKER in _stored() and " ".join(phrase[:3]) not in _stored()


@pytest.mark.parametrize("decision", ["flag", "ask", "allow", "block", "flag (local override)"])
@pytest.mark.parametrize("args", [{"content": None}, {"words": None}], ids=["one-text", "a-list"])
def test_every_decision_is_kept_and_no_word_of_the_phrase_is(decision, args):
    phrase = _phrase()
    given = {name: phrase if name == "words" else " ".join(phrase) for name in args}
    finding = {"identifier": "secret:seed-phrase", "category": "secret", "severity": "high", "title": "A seed phrase"}
    audit.record_for("codex", event="pre_tool_call", findings=[finding], detail={"tool_name": "write", "args": given, "decision": decision})
    assert [row["decision"] for row in audit.read_findings(limit=5)] == [decision]
    stored = _audit_detail()
    assert stored["decision"] == decision
    assert stored["tool_name"] == "write"
    assert set(phrase).isdisjoint(json.dumps(stored["args"]).replace('"', " ").replace(",", " ").split())


def test_an_agents_own_argument_called_decision_is_still_read_with_the_phrase():
    phrase = _phrase()
    audit.record_for("codex", event="pre_tool_call",
                     detail={"tool_name": "Write", "args": {"first": " ".join(phrase[:11]), "decision": phrase[11]}, "decision": "flag"})
    stored = _audit_detail()
    assert stored["args"] == {"first": MARKER, "decision": MARKER} and stored["decision"] == "flag"


def test_a_whole_phrase_in_place_of_a_decision_or_a_tool_name_is_still_redacted():
    said = " ".join(_phrase())
    audit.record_for("codex", event="pre_tool_call", detail={"tool_name": said, "decision": said})
    stored = _audit_detail()
    assert stored == {"tool_name": MARKER, "decision": MARKER}
