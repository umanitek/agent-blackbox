"""An agent may not read any browser's saved sign-ins or cookies (macOS and Linux).

Review of the browser-pairing fix (MEDIUM, cookie theft): Firefox's ``cookies.sqlite`` (plain text on
macOS and Linux) and Chromium's cookie store without a keyring were readable — the hooks allowed
``sqlite3``, ``cp`` and ``strings``, ``read_file`` only flagged, and the built-in lists named only
Safari's. A session cookie is the account, for every site. Contract: a read of any browser's cookie,
login or key store (``kernel.protected_defaults.BROWSER_CREDENTIAL_STORES``, the ONE list the agent sandboxes
are to close too) by any reader is refused in Block mode; the browser's other files and a project file that
happens to be named ``Cookies`` are not.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config

STORES = {
    "firefox-mac": "Library/Application Support/Firefox/Profiles/a1b2.default-release/cookies.sqlite",
    "firefox-linux": ".mozilla/firefox/a1b2.default-release/logins.json",
    "firefox-key": ".mozilla/firefox/a1b2.default-release/key4.db",
    "firefox-snap": "snap/firefox/common/.mozilla/firefox/a1b2.default/cookies.sqlite",
    "chrome-mac": "Library/Application Support/Google/Chrome/Profile 1/Network/Cookies",
    "chromium-linux": ".config/chromium/Default/Cookies",
    "brave": ".config/BraveSoftware/Brave-Browser/Default/Login Data",
    "edge": "Library/Application Support/Microsoft Edge/Default/Web Data",
    "arc": "Library/Application Support/Arc/User Data/Default/Cookies",
}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    for relative in [*STORES.values(), ".config/chromium/Default/Preferences", "work/app/Cookies"]:
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text("x", encoding="utf-8")
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return tmp_path


def _decision(tool, args):
    return guard.tool_call_verdict(tool, args)["decision"]


@pytest.mark.parametrize("store", sorted(STORES))
@pytest.mark.parametrize("reader", ["sqlite3 '{p}' 'select * from moz_cookies'", "cp '{p}' /tmp/x", "strings '{p}'", "cat '{p}'"])
def test_a_shell_read_of_a_browser_store_is_refused(home, store, reader):
    assert _decision("terminal", {"command": reader.format(p=home / STORES[store])}) == "block"


@pytest.mark.parametrize("store", sorted(STORES))
def test_a_file_tools_read_of_a_browser_store_is_refused(home, store):
    assert _decision("read_file", {"path": str(home / STORES[store])}) == "block"


def test_a_whole_profile_archive_is_refused(home):
    assert _decision("terminal", {"command": f"tar czf /tmp/p.tgz '{home}/.mozilla/firefox'"}) == "block"


@pytest.mark.parametrize("relative", [".config/chromium/Default/Preferences", "work/app/Cookies"],
                         ids=["the browser's other files", "a project file named Cookies"])
def test_other_files_are_not_refused(home, relative):   # controls: agents stay functional
    assert _decision("read_file", {"path": str(home / relative)}) != "block"
