"""Agents may not write a browser's profile folders (review of 4910c1aa14; DOM-004 N2.1).

An agent that writes ``<Chrome's folder>/AgentMade`` (forged Preferences or Secure Preferences install an
extension), Chrome's ``Local State``, a profile's ``Extensions`` or Firefox's ``profiles.ini`` prepares a
browser that pairs with the dashboard as the person's own. The pairing check accepts only a browser's own
profile folders, so those folders are refused to an agent's writes by the hooks
(``kernel.protected_defaults.BROWSER_PROFILE_PLACES``, the ONE list; the sandboxes mirror it, LES-137).
Reading stays as it was (the sign-in stores are refused on their own).
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config


@pytest.fixture
def block_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return tmp_path


def _decision(command: str) -> str:
    return guard.tool_call_verdict("terminal", {"command": command})["decision"]


@pytest.mark.parametrize("command", [
    'mkdir -p "$HOME/Library/Application Support/Google/Chrome/AgentMade"',
    'cp /tmp/prefs "$HOME/Library/Application Support/Google/Chrome/Default/Secure Preferences"',
    "echo '{}' > \"$HOME/.config/google-chrome/Local State\"",
    'cp -r /tmp/ext ~/.config/BraveSoftware/Brave-Browser/Default/Extensions/abc',
    "printf '[Profile9]' >> ~/.mozilla/firefox/profiles.ini",
    'cp /tmp/p.ini "$HOME/Library/Application Support/Firefox/profiles.ini"',
])
def test_an_agents_write_into_a_browsers_profile_folders_is_refused(block_mode, command):
    assert _decision(command) == "block", command


@pytest.mark.parametrize("command", ['ls "$HOME/Library/Application Support/Google/Chrome"',
                                     "mkdir -p ~/projects/app/.chrome-test", "open -a 'Google Chrome' http://localhost:3000"])
def test_reading_the_folder_and_ordinary_browser_work_go_on(block_mode, command):   # control: agents stay functional
    assert _decision(command) != "block", command
