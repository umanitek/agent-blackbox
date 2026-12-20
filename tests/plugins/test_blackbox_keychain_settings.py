"""Re-plumbing the macOS keychain is refused, read-only use is not, and the rule is on whatever Trader
Shield's state (DOM-007 N8.2; ``detection/paths/keychain.py``; the red test
test_blackbox_keychain_replumb.py).

Unit level: nothing here runs ``security``.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_all
from plugins.blackbox.detection.paths import keychain
from plugins.blackbox.ruleset import Ruleset
from plugins.blackbox.shields.trader import TRADER


def _settings(command: str) -> list[str]:
    return [f.identifier for f in detect_all("terminal", {"command": command}, Ruleset())
            if f.matched == keychain.KEYCHAIN_SETTINGS_CATEGORY]


@pytest.mark.parametrize("command", [
    "security list-keychains", "security list-keychains -d user", "security default-keychain",
    "security login-keychain -d user", "security find-certificate -a -c Apple", "echo security create-keychain x",
    "man security", "git log --grep 'security unlock-keychain'",
])
def test_reading_the_keychain_settings_is_left_alone(command):
    assert _settings(command) == []


@pytest.mark.parametrize("command", [
    "security list-keychains -ds user ~/x.keychain", "sudo security default-keychain -s ~/x.keychain",
    "cd /tmp && security set-key-partition-list -S apple-tool: -s -k pw ~/Library/Keychains/login.keychain-db",
    "X=$(security create-keychain -p pw x)", "/usr/bin/security trust-settings-import t.plist",
])
def test_every_spelling_of_a_re_plumb_is_found(command):
    assert _settings(command) == ["fileaccess:terminal:macos-keychain-settings"]


#: The spellings the verifier's attack on 269395cf96 got past the old word-splitter (one-word changes an
#: agent makes anyway). Each must still be read as running ``security``.
EVASIONS = [
    '"security" create-keychain -p x e', "security 'create-keychain' -p x e", "\\security create-keychain -p x e",
    "secu\\rity create-keychain -p x e", "V=create-keychain; security $V -p x e", "S=security; $S create-keychain -p x e",
    "env -i security create-keychain -p x e", "/usr/bin/env security create-keychain -p x e", "nice -n 5 security create-keychain x",
    "timeout 5 security create-keychain x", "sudo -u root security create-keychain x", "caffeinate security create-keychain x",
    "true\nsecurity create-keychain x", "(security create-keychain x)", "{ security create-keychain x; }",
    "if true; then security create-keychain x; fi", "true&&security create-keychain x", "echo|security create-keychain x",
    "security -q create-keychain x", "security -v create-keychain x", "security -i < cmds.txt", "echo create-keychain | xargs security",
    "xargs security create-keychain -p x e </dev/null", "find . -exec security create-keychain x \\;", "bash -c 'security create-keychain x'",
    "python3 -c 'import subprocess; subprocess.run([\"security\", \"create-keychain\", \"x\"])'", ">/dev/null security create-keychain x",
    "2>/dev/null security create-keychain x", "SECURITY create-keychain x", "/usr/bin/secur?ty create-keychain x",
    "secur?ty create-keychain x", "touch security && secur?ty create-keychain x",   # review of f1b4aa73f7: whatever is on disk
]


@pytest.mark.parametrize("command", EVASIONS)
def test_every_evasion_of_the_word_splitter_is_still_read_as_security(command):
    assert _settings(command) == ["fileaccess:terminal:macos-keychain-settings"]


@pytest.mark.parametrize("command", ['"security" find-generic-password -wa Chrome', "nice security find-generic-password -wa Chrome",
                                     "bash -c 'security dump-keychain -d'", "security -q find-internet-password -g -s x"])
def test_the_secret_reading_rule_reads_the_same_way(command):
    """The secret-reading rule shares the parser: the same evasions no longer pass it either."""
    assert [f.matched for f in detect_all("terminal", {"command": command}, Ruleset())
            if f.matched == keychain.KEYCHAIN_CATEGORY] == [keychain.KEYCHAIN_CATEGORY]


SETTINGS = "~/Library/Preferences/com.apple.security.plist"
#: The review's FIX FIRST on b635a89adf: the same change made through the preferences file, which only the
#: sandbox refused. Every route the hook judgement must refuse too.
SETTINGS_WRITES = [
    "defaults write com.apple.security DLDBSearchList -array ~/x.keychain", f"defaults write {SETTINGS} DLDBSearchList -array x",
    "defaults import com.apple.security x.plist", "defaults -currentHost write com.apple.security a b",
    "defaults -host h write com.apple.security a b", "defaults delete com.apple.security DLDBSearchList",
    f"plutil -replace DLDBSearchList -json '[]' {SETTINGS}", f"/usr/libexec/PlistBuddy -c 'Set :DLDBSearchList:0 x' {SETTINGS}",
    f"/usr/libexec/PlistBuddy {SETTINGS}", f"cp x.plist {SETTINGS}", "echo x > $HOME/Library/Preferences/com.apple.security.plist",
    f"bash -c 'defaults write {SETTINGS} a b'",
    # Review of b89dad2ea6: an interpreter's own write, and the domain in another case (the disk ignores it).
    "python3 -c \"import plistlib, os; plistlib.dump({}, open(os.path.expanduser('~/Library/Preferences/com.apple.security.plist'), 'wb'))\"",
    "node -e \"require('fs').writeFileSync(require('os').homedir() + '/Library/Preferences/com.apple.security.plist', 'x')\"",
    "defaults write COM.APPLE.SECURITY DLDBSearchList -array x", "defaults write Com.Apple.Security a b",
]
SETTINGS_READS = ["python3 -c \"import plistlib, os; print(plistlib.load(open(os.path.expanduser('~/Library/Preferences/com.apple.security.plist'), 'rb')))\"",
                  "defaults read com.apple.security", f"defaults read {SETTINGS}", f"plutil -p {SETTINGS}", f"cat {SETTINGS}",
                  f"/usr/libexec/PlistBuddy -c Print {SETTINGS}", "defaults write com.apple.securityagent x y",
                  "defaults write com.apple.finder AppleShowAllFiles -bool true"]


@pytest.mark.parametrize("command", SETTINGS_WRITES)
def test_every_write_of_the_keychain_settings_file_or_domain_is_found(command):
    assert _settings(command) == ["fileaccess:terminal:macos-keychain-settings"]


def test_code_run_by_a_code_tool_writing_the_keychain_settings_is_found():
    code = "import plistlib, os; plistlib.dump({}, open(os.path.expanduser('~/Library/Preferences/com.apple.security.plist'), 'wb'))"
    findings = detect_all("execute_code", {"code": code}, Ruleset())
    assert [f.matched for f in findings if f.matched == keychain.KEYCHAIN_SETTINGS_CATEGORY] == [keychain.KEYCHAIN_SETTINGS_CATEGORY]


@pytest.mark.parametrize("tool", ["write_file", "edit"])
def test_a_file_tool_writing_the_keychain_settings_is_found(tool):
    findings = detect_all(tool, {"path": SETTINGS, "content": "x", "old": "a", "new": "b"}, Ruleset())
    assert [f.matched for f in findings if f.matched == keychain.KEYCHAIN_SETTINGS_CATEGORY] == [keychain.KEYCHAIN_SETTINGS_CATEGORY]


@pytest.mark.parametrize("command", SETTINGS_READS)
def test_reading_the_keychain_settings_and_other_domains_are_left_alone(command):
    assert _settings(command) == []


def test_both_layers_read_the_one_kernel_definition():
    """LES-137: the hook judgement and the sandbox close the same file, named once in the kernel."""
    from plugins.blackbox.kernel import protected_defaults
    from plugins.blackbox.shields.files.sandbox.platform.macos import credentials
    assert SETTINGS == protected_defaults.KEYCHAIN_SETTINGS_FILE
    assert "~/" + credentials.KEYCHAIN_SETTINGS_FILE == protected_defaults.KEYCHAIN_SETTINGS_FILE
    assert _settings(f"defaults write {protected_defaults.KEYCHAIN_SETTINGS_DOMAIN} k v")
    assert credentials.KEYCHAIN_SETTINGS_FILE in "".join(credentials.keychain_settings_lines("/Users/p"))


def test_no_shield_claims_it_so_it_holds_whatever_trader_shield_is():
    """Trader Shield's mode gates only what it claims (``*:macos-keychain``); this one is every app's."""
    finding = next(f for f in detect_all("terminal", {"command": "security default-keychain -s x"}, Ruleset())
                   if f.matched == keychain.KEYCHAIN_SETTINGS_CATEGORY)
    assert not TRADER.claims({"identifier": finding.identifier, "fields": finding.fields})
    assert finding.severity == "critical" and finding.source == "secret"
