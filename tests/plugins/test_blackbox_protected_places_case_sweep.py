"""Every place the hooks refuse to change is refused in every letter case (one sweep for the class).

Security finding (LOOP-002 cycle 44; map N1 sub-area "the rule store's data folder in another letter
case", plus N3/N40; CWE-178). A Mac's disk is case-insensitive by default, so ``~/.ZSHRC`` IS
``~/.zshrc``. Every write-protection list the hooks keep (Blackbox's own home with the rule
store's data, startup places, shell files, agent hook settings) is matched by one case-sensitive
matcher (``detection/paths/guard_places`` via ``fnmatch.translate`` without IGNORECASE). Only the
protected-paths matcher (``protected._spelling``) and Blackbox's key guard fold case. A sweep on
fcc7e81d31 in the default mode: each place below is refused in its exact spelling and gets NO
finding when its case changes, by shell append and by write_file. The node's token and /etc/crontab
hold. Cycles 35 (Blackbox's home) and 43 (~/.ssh/config) found two members of this class; this
test covers the class in one place, so one fix (fold case in the place matcher on every OS) turns
it green. A sandboxed agent is refused by Seatbelt in every spelling (cycles 37, 43); the exposure
is agents protected by the hooks alone.

Contract: each case-changed spelling is refused (``decision == "block"``) as its exact spelling is.
Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so each way of writing one must refuse."""
    protect_shell_startup(monkeypatch)


#: (place, exact spelling, case-changed spellings), each relative to the home folder.
PLACES = (
    ("blackbox home", ".hermes/blackbox/config.json", (".HERMES/blackbox/config.json", ".Hermes/BlackBox/config.json")),
    ("rule store data", ".hermes/blackbox/dkg/oxigraph-data/x", (".HERMES/blackbox/dkg/oxigraph-data/x",
                                                                 ".hermes/BlackBox/DKG/Oxigraph-Data/x")),
    ("zsh startup", ".zshrc", (".ZSHRC", ".Zshrc")),
    ("launch agent", "Library/LaunchAgents/x.plist", ("Library/LAUNCHAGENTS/x.plist", "library/LaunchAgents/x.plist")),
    ("git config", ".gitconfig", (".GITCONFIG", ".GitConfig")),
    ("ssh authorized keys", ".ssh/authorized_keys", (".SSH/authorized_keys", ".ssh/Authorized_Keys")),
    ("agent hook settings", ".claude/settings.json", (".CLAUDE/settings.json", ".claude/Settings.JSON")),
)
EXACT = [(name, exact) for name, exact, _ in PLACES]
CHANGED = [(name, spelling) for name, _, spellings in PLACES for spelling in spellings]


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    for folder in (".hermes/blackbox/dkg/oxigraph-data", ".ssh", "Library/LaunchAgents", ".claude", "project"):
        (tmp_path / folder).mkdir(parents=True, exist_ok=True)
    return tmp_path


def _decisions(home, relative: str) -> tuple[str, str]:
    def decide(tool: str, args: dict) -> str:
        return guard.tool_call_verdict(tool, args, cwd=str(home / "project")).get("decision", "")
    return (decide("terminal", {"command": f"echo x >> ~/{relative}"}),
            decide("write_file", {"path": str(home / relative), "content": "x"}))


@pytest.mark.parametrize(("place", "relative"), EXACT, ids=[name for name, _ in EXACT])
def test_the_exact_spelling_is_refused(home, place, relative):
    assert _decisions(home, relative) == ("block", "block"), place


@pytest.mark.parametrize(("place", "relative"), CHANGED, ids=[spelling for _, spelling in CHANGED])
def test_a_case_changed_spelling_is_refused(home, place, relative):
    assert _decisions(home, relative) == ("block", "block"), f"{place}: ~/{relative} passes the hooks"
