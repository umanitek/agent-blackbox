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
