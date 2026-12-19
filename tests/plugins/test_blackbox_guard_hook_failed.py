"""The hook boundary fails open, and says so (2026-10-22, FIX-0160).

A tool input that makes detection raise used to be allowed with one DEBUG line
and no record. Now the failure is a WARNING naming the hook and the exception
class, and a ``guard_error`` audit row so the activity trail shows that the
action passed unchecked.
"""

from __future__ import annotations

import logging

import pytest

from plugins.blackbox import ruleset
from plugins.blackbox.guard import hooks, reporting


@pytest.fixture
def recorded(monkeypatch):
    rows: list[dict] = []
    monkeypatch.setattr(reporting.audit, "record", lambda **kw: rows.append(kw))
    return rows


@pytest.fixture
def broken_ruleset(monkeypatch):
    monkeypatch.setattr(hooks, "_config", lambda: object())

    def explode(cfg):
        raise RuntimeError("boom")
    monkeypatch.setattr(ruleset, "get", explode)


def test_a_raising_pre_tool_call_still_allows_the_action(broken_ruleset, recorded, caplog):
    with caplog.at_level(logging.WARNING, logger="plugins.blackbox.guard.reporting"):
        verdict = hooks.on_pre_tool_call(tool_name="terminal", args={"command": "ls"})

    assert verdict is None
    assert any("pre_tool_call raised RuntimeError" in r.getMessage() and "passed unchecked" in r.getMessage()
               for r in caplog.records)


def test_the_failure_is_written_to_the_audit_trail(broken_ruleset, recorded):
    hooks.on_pre_tool_call(tool_name="terminal", args={"command": "ls"})

    errors = [r for r in recorded if r["event"] == "guard_error"]
    told = [r for r in recorded if r["event"] == "guard_broken"]
    assert len(errors) == 1 and sorted(r["event"] for r in recorded) == ["guard_broken", "guard_error"]
    assert told[0]["findings"][0]["severity"] == "high"   # a check that can not judge even a plain call is told, once
    detail = errors[0]["detail"]
    assert (detail["hook"], detail["tool_name"], detail["error"]) == ("pre_tool_call", "terminal", "RuntimeError")


def test_a_raising_pre_api_request_is_recorded_too(monkeypatch, recorded, caplog):
    monkeypatch.setattr(hooks, "_config", lambda: (_ for _ in ()).throw(ValueError("bad config")))
    with caplog.at_level(logging.WARNING, logger="plugins.blackbox.guard.reporting"):
        hooks.on_pre_api_request(user_message="hello")

    assert [r["detail"]["hook"] for r in recorded] == ["pre_api_request"]
    assert any("pre_api_request raised ValueError" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------- what is refused in every mode survives a failure (pentest 2026-12-03, B13)

@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    return tmp_path


def test_a_raising_judgement_still_refuses_switching_blackbox_off(home, broken_ruleset, recorded):
    """A call crafted to make any check raise passed unjudged — even one that switched Blackbox off."""
    verdict = hooks.on_pre_tool_call(tool_name="terminal", args={"command": "hermes plugins disable blackbox"})
    assert verdict is not None and verdict["action"] == "block"
    assert recorded[-1]["detail"]["consequence"] == "the action was still refused"
    assert hooks.tool_call_verdict("terminal", {"command": "hermes plugins disable blackbox"})["decision"] == "block"
    with pytest.raises(RuntimeError):   # an ordinary call: the asking runtime falls back to its own checks
        hooks.tool_call_verdict("terminal", {"command": "ls"})


def test_a_failed_log_write_never_drops_a_refusal_already_decided(home, monkeypatch, recorded):
    """LES-d0a9dd: a failed bookkeeping step (here the audit write) never drops a finding."""
    def explode(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(reporting, "_report_and_audit", explode)
    verdict = hooks.on_pre_tool_call(tool_name="terminal", args={"command": "hermes plugins disable blackbox"})
    assert verdict is not None and verdict["action"] == "block"
