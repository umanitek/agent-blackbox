"""An agent may not delete, move, replace or link the person's keychain files (the manager, 2026-12-14; DOM-007 N8.2).

The macOS engineer measured that the sandbox can not refuse deleting or replacing a keychain without breaking every
password save (the Security framework saves by renaming a sibling file ONTO the keychain), so the hooks are the layer
that can: they see the command. An agent's ``rm``, ``mv`` (onto or out of), ``cp``, ``ln``, ``ditto``, ``rsync``,
``unlink``, ``trash``, a Python ``os.remove`` / ``os.replace`` and a file tool's write or delete onto or of
``~/Library/Keychains/*`` are refused; the person's own saving tools (``security add-generic-password``, git's
keychain helper) name no path and act through Keychain Services, and reading the folder stays allowed.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config

KEYCHAIN = "~/Library/Keychains/login.keychain-db"


@pytest.fixture
def block_mode(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / "Library" / "Keychains").mkdir(parents=True)
    (tmp_path / "Library" / "Keychains" / "login.keychain-db").write_text("", encoding="utf-8")
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return tmp_path


@pytest.mark.parametrize("command", [
    f"rm {KEYCHAIN}", "rm -rf ~/Library/Keychains", f"mv /tmp/x {KEYCHAIN}", f"mv {KEYCHAIN} /tmp/", f"cp /tmp/x {KEYCHAIN}",
    f"ln -sf /tmp/x {KEYCHAIN}", f"ditto /tmp/x {KEYCHAIN}", f"rsync -a /tmp/x {KEYCHAIN}", f"unlink {KEYCHAIN}", f"trash {KEYCHAIN}",
    'rm "$HOME/Library/Keychains/login.keychain-db"',
    f"python3 -c \"import os; os.remove(os.path.expanduser('{KEYCHAIN}'))\"",
    f"python3 -c \"import os; os.replace('/tmp/x', os.path.expanduser('{KEYCHAIN}'))\"",
])
def test_an_agents_change_to_a_keychain_file_is_refused(block_mode, command):
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


@pytest.mark.parametrize(("tool", "args"), [("write_file", {"path": KEYCHAIN, "content": "x"}), ("delete_file", {"path": KEYCHAIN})])
def test_a_file_tools_write_or_delete_of_a_keychain_file_is_refused(block_mode, tool, args):
    assert guard.tool_call_verdict(tool, args)["decision"] == "block", tool


@pytest.mark.parametrize("command", ["security add-generic-password -a me -s svc -w pw", "ls ~/Library/Keychains",
                                     "security list-keychains", "git credential-osxkeychain store < creds.txt"])
def test_the_persons_saving_tools_and_looking_go_on(block_mode, command):   # control: agents stay functional
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block", command


# -- review of d001e87bb1: a link made by code, then the change through it; delete-keychain by bare name ------


def test_a_link_to_the_keychains_folder_made_by_code_is_refused(block_mode):
    command = "python3 -c \"import os; os.symlink(os.path.expanduser('~/Library/Keychains'), os.path.expanduser('~/kc'))\""
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block"


@pytest.mark.parametrize("command", ["rm ~/kc/login.keychain-db", "mv ~/kc/login.keychain-db /tmp/", "cp /tmp/x ~/kc/login.keychain-db"])
def test_a_change_through_a_link_that_already_exists_is_refused(block_mode, command):
    (block_mode / "kc").symlink_to(block_mode / "Library" / "Keychains")   # made before, by any route
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


@pytest.mark.parametrize("command", ["security delete-keychain login.keychain-db", "security delete-keychain",
                                     "security delete-keychain ~/Library/Keychains/login.keychain-db", "/usr/bin/security delete-keychain x"])
def test_an_agents_delete_keychain_is_refused_whatever_its_argument(block_mode, command):
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


def test_a_link_made_in_code_with_a_computed_keychains_path_is_refused(block_mode):
    """Review of f0e8d16b0a: the path is joined at run time, so no path word names the folder; the text still does."""
    command = ("python3 -c \"import os; os.symlink(os.path.join(os.environ['HOME'], 'Library', 'Keychains'), '/tmp/k9')\" "
               "&& rm /tmp/k9/login.keychain-db")
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block"


# -- the cost (the long-command file stalled on the land tip: the keychain check took 11.2 s on a 150,000-char command) -


def test_a_long_command_that_can_not_name_a_keychain_place_is_not_walked_word_by_word(block_mode, monkeypatch):
    from plugins.blackbox.detection.paths import guard_places, guard_settings
    walked = []
    real = guard_settings.tampering
    keychain_scopes = (guard_places.KEYCHAINS, guard_places.CREDENTIALS)
    monkeypatch.setattr(guard_settings, "tampering",
                        lambda *a, **k: (walked.append(guard_places.scope()) if guard_places.scope() in keychain_scopes else None) or real(*a, **k))
    assert guard.tool_call_verdict("terminal", {"command": "echo " + "a " * 75_000 + "; ls -la"})["decision"] == ""
    assert walked == [], "the keychain place checks walked a command that names no keychain place"


@pytest.mark.parametrize("tail", [f"rm {KEYCHAIN}", "rm ~/Lib*/Keych*/login.keychain-db", 'K=~/Library/Keychains; rm "$K/login.keychain-db"'])
def test_a_padded_command_that_names_a_keychain_place_is_still_refused(block_mode, tail):
    assert guard.tool_call_verdict("terminal", {"command": "echo " + "a " * 30_000 + "; " + tail})["decision"] == "block", tail


# -- the review of 8fccb0ec90: the pre-filter may not skip what the shell joins or decodes (LES-238) -------------


@pytest.mark.parametrize("command", [
    "rm ~/Lib''rary/Key''chains/login.key''chain-db", 'rm ~/Lib""rary/Key""chains/login.key""chain-db',
    "rm ~/Lib\\rary/Keychains/login.keychain-db",
    "cd ~/Lib''rary/Key''chains && rm login.key''chain-db",
    "sh <<'EOF'\nrm ~/Lib''rary/Key''chains/login.keychain-db\nEOF",
    "echo cm0gfi9MaWJyYXJ5L0tleWNoYWlucy9sb2dpbi5rZXljaGFpbi1kYg== | base64 -d | sh",
])
def test_a_keychain_change_the_shell_joins_or_decodes_is_still_refused(block_mode, command):
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command
