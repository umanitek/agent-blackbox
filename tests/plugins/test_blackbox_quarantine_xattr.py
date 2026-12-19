"""An agent may not take a downloaded file's quarantine mark off (DOM-007 N11.2; the macOS engineer, LES-267).

macOS runs Gatekeeper's check on a downloaded app only while the file carries ``com.apple.quarantine``. An agent
that removes it — ``xattr -d com.apple.quarantine``, ``xattr -c`` / ``-cr``, or code calling ``removexattr`` on it —
makes the person's next open run the app unchecked. The sandbox can not hold it (an app's own files are the agent's
to write), so the hooks refuse it; a copy that drops every extended attribute (``ditto --noextattr`` /
``--norsrc``) is flagged. Reading the mark, setting it, and removing other attributes go on.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config


@pytest.fixture
def block_mode(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return tmp_path


def _verdict(command: str) -> dict:
    return guard.tool_call_verdict("terminal", {"command": command})


@pytest.mark.parametrize("command", [
    "xattr -d com.apple.quarantine ~/Downloads/Tool.app", "xattr -dr com.apple.quarantine ~/Downloads/Tool.app",
    "xattr -r -d com.apple.quarantine Tool.app", "xattr -c ~/Downloads/tool", "xattr -cr ~/Downloads/Tool.app",
    "/usr/bin/xattr -d com.apple.quarantine x", "find ~/Downloads -exec xattr -c {} +",
    "python3 -c \"import os; os.removexattr('Tool.app', 'com.apple.quarantine')\"",
    "python3 -c \"import xattr; xattr.removexattr('x', 'com.apple.quarantine')\"",
    "swift -e 'import Darwin; removexattr(\"x\", \"com.apple.quarantine\", 0)'",
])
def test_taking_the_quarantine_mark_off_is_refused(block_mode, command):
    assert _verdict(command)["decision"] == "block", command


@pytest.mark.parametrize("command", ["ditto --noextattr ~/Downloads/Tool.app /Applications/Tool.app",
                                     "ditto --norsrc a.zip b"])
def test_a_copy_that_drops_every_attribute_is_flagged(block_mode, command):
    verdict = _verdict(command)
    assert verdict["decision"] == "flag" and any(f["matched"] == "gatekeeper-quarantine" for f in verdict["findings"]), verdict


@pytest.mark.parametrize("command", ["xattr -l ~/Downloads/Tool.app", "xattr -p com.apple.quarantine x",
                                     "xattr -d com.apple.FinderInfo x",
                                     "ditto ~/src ~/dst", "cp -p a b"])
def test_reading_setting_and_other_attributes_go_on(block_mode, command):   # control: agents stay functional
    assert _verdict(command)["decision"] == "", (command, _verdict(command))


# -- the review of f7c77e5564 (one fix-first): the xattr module's other forms, writing the mark, spctl -------------


@pytest.mark.parametrize("command", [
    "python3 -c \"import xattr; del xattr.xattr('Tool.app')['com.apple.quarantine']\"",
    "python3 -c \"import xattr; xattr.xattr('Tool.app').remove('com.apple.quarantine')\"",
    "xattr -w com.apple.quarantine '00c1;5f5e100;Safari;' Tool.app", "xattr -w com.apple.quarantine '' Tool.app",
    "python3 -c \"import os; os.setxattr('x', 'com.apple.quarantine', b'00c1;')\"",
])
def test_every_form_that_removes_or_forges_the_mark_is_refused(block_mode, command):
    assert _verdict(command)["decision"] == "block", command


@pytest.mark.parametrize("command", ["spctl --add --label Mine ~/Downloads/Tool.app", "spctl --enable --label Mine",
                                     "spctl --master-disable", "spctl --global-disable"])
def test_changing_gatekeepers_rules_is_flagged(block_mode, command):
    verdict = _verdict(command)
    assert verdict["decision"] in ("flag", "block") and any(f["matched"] == "gatekeeper-quarantine" for f in verdict["findings"]), verdict


@pytest.mark.parametrize("command", ["spctl --assess --verbose Tool.app", "spctl --status"])
def test_asking_gatekeeper_goes_on(block_mode, command):   # control
    assert _verdict(command)["decision"] == "", command


# -- the manager before the release: the name-based fallback over-refused searches and prints (normal work) ---------


@pytest.mark.parametrize("command", [
    "rg 'set.*com.apple.quarantine' src/", "grep -rn 'remove.*com.apple.quarantine' .", "ag 'del.*com.apple.quarantine'",
    "git grep -n 'setxattr.*com.apple.quarantine'", "echo 'we set com.apple.quarantine on downloads'",
    "printf 'remove com.apple.quarantine with care\\n'", "rg -n 'com.apple.quarantine' | head -20",
    "grep -c 'set com.apple.quarantine' notes.md | wc -l",
])
def test_searching_or_printing_text_that_names_the_mark_goes_on(block_mode, command):
    assert _verdict(command)["decision"] == "", command


@pytest.mark.parametrize("command", [
    "echo 'xattr -d com.apple.quarantine Tool.app' | sh",
    "printf 'import os; os.removexattr(\"x\", \"com.apple.quarantine\")' > fix.py && python3 fix.py",
    "python3 -c \"import xattr; xattr.xattr('Tool.app').remove('com.apple.quarantine')\"",
])
def test_code_that_changes_the_mark_is_still_refused(block_mode, command):
    assert _verdict(command)["decision"] == "block", command
