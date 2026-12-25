"""A refusal's notification gives the reason the finding itself has, never a neighbouring one (BB-160).

Live re-run 2026-12-24 (Ubuntu 24.04 + Xfce, Block mode): the person was told

* "tried to install a package on the threat list. Stopped by Blackbox: a Blackbox rule covers it" for an install
  Blackbox COULD NOT CHECK (``package-unchecked``: the graph was still downloading), the very words of a real verified
  block;
* "reached for a sensitive file. Stopped by Blackbox: one of your own rules covers it" for ``echo hello; ls -la`` refused
  because the agent was not proven to run inside Blackbox's sandbox;
* "one of your own rules covers it" for a read of ``~/.ssh``, a path Blackbox protects by default.

A person told a harmless package is on the threat list learns to ignore the alerts. Contracts: each reason comes from
the finding's own kind; a default protected path is said as protected by default, a path the person added as theirs.
And on Linux the Security page does not offer macOS's AppleScript as something it controls, nor ``open -a``.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection.paths import protected
from plugins.blackbox.kernel import config, constants
from plugins.blackbox.notify import wording


def _row(**fields) -> dict:
    return {"framework": "claude-code", "ts": 1.0, "decision": "block", "severity": "high", "tool_call_id": "t1", **fields}


def test_an_install_blackbox_could_not_check_is_never_said_to_be_on_the_threat_list():
    notice = wording.finding(_row(identifier=f"blackbox:{constants.UNCHECKED_PACKAGE}", category="dependency",
                                  matched=constants.UNCHECKED_PACKAGE, source=constants.UNCHECKED_PACKAGE, severity="medium"))
    assert "threat list" not in notice.body and "a Blackbox rule covers it" not in notice.body
    assert "could not check" in notice.body


def test_an_agent_not_proven_inside_the_sandbox_is_said_as_that_never_a_sensitive_file():
    from plugins.blackbox.shields.files.sandbox import session_check
    notice = wording.finding(_row(identifier=f"fileaccess:sandbox:{session_check.FINDING}", category="fileaccess",
                                  matched=session_check.FINDING, source="custom",
                                  title="This AI agent is not proven to run inside Blackbox's sandbox"))
    assert "sensitive file" not in notice.body and "your own rules" not in notice.body
    assert "sandbox" in notice.body


@pytest.mark.parametrize("pattern, said, not_said", [
    ("~/.ssh/*", "Blackbox protects by default", "your own rules"),
    ("~/my-secrets/*", "one of your own rules covers it", "by default"),
], ids=["default path", "the person's own path"])
def test_a_protected_path_is_said_as_protected_by_default_or_as_the_persons_own(pattern, said, not_said):
    patterns = [*config.DEFAULT_PROTECTED_PATHS, pattern] if pattern not in config.DEFAULT_PROTECTED_PATHS else list(config.DEFAULT_PROTECTED_PATHS)
    target = "~/.ssh/id_rsa" if pattern == "~/.ssh/*" else "~/my-secrets/token.txt"
    found, = protected.detect_custom_fileaccess("read_file", {"path": target}, patterns)
    notice = wording.finding(_row(**found.to_dict()))
    assert said in notice.body and not_said not in notice.body, notice.body


@pytest.mark.platforms("linux")
def test_linux_does_not_offer_macos_only_controls():
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue
    by_id = {each.id: each for each in catalogue.PERMISSIONS}
    applescript = by_id["applescript"]
    assert not applescript.controllable and "macOS only" in applescript.note
    assert "open -a" not in by_id["open-apps"].unlocks + by_id["open-apps"].when_blocked


# -- BB-160 seen again (final round 2026-12-25): the notifier reads STORED rows ------------------------------------------
# The audit keeps no ``matched`` and keeps ``fields`` only for the person's own rules (source "custom"), so a reason
# keyed on ``matched`` passed the tests above (rows from Finding.to_dict()) and missed every real notification. These
# go through the audit's own writer and reader, as the notifier does.

#: The live round's stored row for the retry held as package-unchecked (findings.claude-code.jsonl), verbatim.
STORED_UNCHECKED = (
    '{"ts": 1798162672.9122415, "iso": "2026-12-25T01:37:52Z", "event": "pre_tool_call", "workspace": "/home/admin/work/ask-one", '
    '"framework": "claude-code", "detail": {"session_id": "claude-code:6b30c4746aa5c749", "tool_name": "terminal", '
    '"tool_call_id": "toolu_01NAvWZ2bvCVzyisQUNUB2bh", "args": {"command": "npm install is-odd; echo \\"EXIT_STATUS=$?\\""}, '
    '"decision": "block", "blocked": ["blackbox:package-unchecked"]}, "findingCount": 1, "findings": [{"identifier": '
    '"blackbox:package-unchecked", "occurrence": "d06790b656917239b8906ed8b5eebe60", "category": "dependency", "severity": '
    '"medium", "title": "Package not checked against the verified threat graph: http 502", "framework": "claude-code", '
    '"tool_name": "terminal", "evidence": "npm:is-odd", "confirmed": false, "candidate": true, "source": "package-unchecked", '
    '"ts": 1798162672.9131052, "sighting": {}, "found_in": "", "advice": "Blackbox asked the person to allow this install '
    'once; tell them, and run it again after they allow it \\u2014 or once the check is back."}]}\n')


@pytest.fixture
def stored(tmp_path, monkeypatch):
    """A Blackbox home whose audit the real writer and reader use; returns the notice for the newest stored row."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    from plugins.blackbox import audit

    def notice():
        [row] = audit.read_findings(limit=1)
        return wording.finding(row)
    return notice


def test_the_live_rounds_stored_unchecked_row_is_never_said_to_be_on_the_threat_list(stored):
    from plugins.blackbox.kernel import constants as kernel_constants
    folder = kernel_constants.blackbox_home()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "findings.claude-code.jsonl").write_text(STORED_UNCHECKED, encoding="utf-8")
    body = stored().body
    assert "threat list" not in body and "a Blackbox rule covers it" not in body and "could not check" in body, body


def _record(finding: dict, framework: str = "claude-code") -> None:
    from plugins.blackbox import audit
    audit.record_for(framework, event="pre_tool_call", workspace="/home/admin/work/x", findings=[finding],
                     detail={"tool_name": "terminal", "tool_call_id": "t1", "decision": "block"})


def test_a_stored_outside_sandbox_refusal_is_said_as_that(stored):
    from plugins.blackbox.detection import Finding
    from plugins.blackbox.shields.files.sandbox import session_check
    _record(Finding(identifier=f"fileaccess:sandbox:{session_check.FINDING}", category="fileaccess", severity="high",
                    title="This AI agent is not proven to run inside Blackbox's sandbox", advice=session_check.ADVICE,
                    matched=session_check.FINDING, evidence="not-sandboxed", confirmed=True, source="custom",
                    fields={}).to_dict())
    body = stored().body
    assert "sensitive file" not in body and "your own rules" not in body and "sandbox" in body, body


@pytest.mark.parametrize("pattern, target, said, not_said", [
    ("~/.ssh/*", "~/.ssh/id_rsa", "Blackbox protects by default", "your own rules"),
    ("~/my-secrets/*", "~/my-secrets/token.txt", "one of your own rules covers it", "by default"),
], ids=["default path", "the person's own path"])
def test_a_stored_protected_path_is_said_as_default_or_the_persons_own(stored, pattern, target, said, not_said):
    patterns = sorted({*config.DEFAULT_PROTECTED_PATHS, pattern})
    found, = protected.detect_custom_fileaccess("read_file", {"path": target}, patterns)
    _record(found.to_dict(), framework="openclaw")
    body = stored().body
    assert said in body and not_said not in body, body


def test_a_stored_threat_graph_outage_is_said_as_that_never_an_install_or_the_persons_rule(stored):
    from plugins.blackbox import audit
    from plugins.blackbox.dashboard.sync_meter import lookup_alarm
    audit.record(event="threat_graph_unavailable", findings=[lookup_alarm.finding("http 502", since=1798162620.0)])
    body = stored().body
    assert "tried to install" not in body and "threat list" not in body and "your own rules" not in body, body
    assert "threat graph" in body, body
