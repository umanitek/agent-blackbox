"""The keychain go-between: a sandboxed agent's ``security`` runs OUTSIDE the sandbox, one item at a time (DEC-257,
part 4 of the 1.9.1 everyday sandbox; brokered/keychain_items.py).

* an agent type's own sign-in (Claude Code's) is read without asking while the ``keychain`` permission allows it,
  and refused when the person blocked the keychain;
* any other item is asked for by its name (``keychain-items``, one request per item); the person's allow for this
  agent type opens that item only;
* dumping, exporting, unlocking and widening an item's trust are refused in every mode; what reads no secret item
  (identities, certificates, trust settings) passes straight through to the system's security;
* the asker is the process holding the connection: another agent type never borrows an agent's own item or rule;
* the value comes back in the reply only: no job keeps it, and the audit row names the item, never the value;
* a machine whose platform cannot run ``security`` for an agent yet says so (LES-160), and asks nobody.
"""

from __future__ import annotations

import dataclasses
import sys

import pytest

from plugins.blackbox import audit
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox import permissions, platform
from plugins.blackbox.shields.files.sandbox.brokered import keychain_items
from plugins.blackbox.shields.files.sandbox.packages import jobs
from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, TARGET_ITEM, grants, judge, requests
from plugins.blackbox.shields.shield_api import InstanceRef, Peer, ShieldApiError, ShieldContext

CLAUDE_PID, CODEX_PID = 4242, 5353
OWNERS = {CLAUDE_PID: InstanceRef("claude-code", "claude-code:s1"), CODEX_PID: InstanceRef("codex", "codex:s1")}
VALUE = "value-that-must-not-be-recorded"
OWN = "Claude Code-credentials"   # Claude Code's sign-in (kernel.agent_hosts.keychain_items)
#: The person's keychain modes are macOS's: on Linux the keychain stays closed inside the sandbox and the permission can
#: not be set (catalogue KEYCHAIN_BLOCKED), and the go-between has no ``security`` to run (DEC-264: it answers 501).
MACOS_KEYCHAIN = pytest.mark.skipif(sys.platform != "darwin", reason="the keychain's modes are macOS's: on Linux the "
                                    "permission can not be set and the go-between answers 501 (DEC-264)")


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code", "codex"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)

    def persist(updates):
        state.update(updates)
        return True

    monkeypatch.setattr(kernel_settings, "_persist", persist)
    patched = tuple(dataclasses.replace(each, controllable=True, note="") if each.targets else each for each in permissions.PERMISSIONS)
    monkeypatch.setattr(judge, "PERMISSIONS", patched)
    for each in patched:
        monkeypatch.setitem(BY_ID, each.id, each)
    requests.reset()
    grants.reset()
    yield state
    requests.reset()
    grants.reset()


@pytest.fixture
def ran(monkeypatch):
    calls: list[list[str]] = []

    def security(argv):
        calls.append(list(argv))
        return 0, VALUE + "\n", ""
    monkeypatch.setattr(keychain_items, "run_security", security)
    return calls


@pytest.fixture
def recorded(monkeypatch):
    rows: list[dict] = []
    monkeypatch.setattr(audit, "record_for", lambda *args, **kwargs: rows.append({"args": args, **kwargs}))
    return rows


def _call(argv, pid=CLAUDE_PID, **extra):
    peer = Peer("127.0.0.1", 50000 + pid % 1000, 9700)
    context = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None, owner_of_pid=OWNERS.get, peer=peer)
    original = platform.connection_pid
    platform.connection_pid = lambda seen: pid if seen == peer else 0
    try:
        return api.API.writes["keychain"](context, {"argv": argv, "cwd": "/", **extra})
    finally:
        platform.connection_pid = original


def _status(argv, pid=CLAUDE_PID):
    with pytest.raises(ShieldApiError) as refused:
        _call(argv, pid)
    return refused.value.status


def test_an_agents_own_sign_in_is_read_without_asking_and_the_value_comes_back_in_the_reply(ran, recorded):
    before = len(jobs._JOBS)
    answer = _call(["find-generic-password", "-a", "me", "-w", "-s", OWN])
    assert answer == {"exit": 0, "out": VALUE + "\n", "err": ""}
    assert ran == [["find-generic-password", "-a", "me", "-w", "-s", OWN]] and requests.pending() == []
    assert len(jobs._JOBS) == before
    assert recorded and all(VALUE not in repr(row) for row in recorded) and OWN in repr(recorded)


@MACOS_KEYCHAIN
def test_the_own_sign_in_is_refused_when_the_person_blocked_the_keychain(entry, ran):
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain", "mode": "block"}]}
    assert _status(["find-generic-password", "-w", "-s", OWN]) == 403 and ran == []


def test_another_item_is_asked_by_its_name_and_the_allow_opens_that_item_only(entry, ran):
    assert _status(["find-generic-password", "-w", "-s", "Docker Credentials"]) == 423
    [request] = requests.pending()
    assert (request.permission, request.target, request.agent) == ("keychain-items", "read/generic/Docker Credentials", "claude-code")
    api.API.writes["permission-answer"](None, {"id": request.id, "choice": "agent"})
    assert _call(["find-generic-password", "-w", "-s", "Docker Credentials"])["out"] == VALUE + "\n"
    assert _status(["find-generic-password", "-w", "-s", "npm token"]) == 423
    assert _status(["find-generic-password", "-w", "-s", "Docker Credentials"], pid=CODEX_PID) == 423


def test_another_agent_type_never_borrows_an_agents_own_item(ran):
    assert _status(["find-generic-password", "-w", "-s", OWN], pid=CODEX_PID) == 423 and ran == []


@pytest.mark.parametrize("argv", [
    ["dump-keychain"], ["dump-keychain", "-d"], ["export", "-t", "identities"], ["unlock-keychain"],
    ["set-generic-password-partition-list", "-s", "x"],   # find-certificate reads no secret: passes through (A2)
    ["add-generic-password", "-s", "x", "-w", "v", "-T", "/usr/bin/curl"],          # widens the item's trust
    ["add-generic-password", "-s", "x", "-w", "v", "-A"],
    ["find-generic-password", "-s", "x", "/Users/me/Library/Keychains/login.keychain-db"],   # another keychain file
])
def test_dumping_exporting_unlocking_and_widening_trust_are_refused_in_every_mode(entry, ran, argv):
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain-items", "mode": "allow"}]}
    assert _status(argv) == 403 and ran == []


@pytest.mark.parametrize("argv", [["find-generic-password", "-w"], ["find-generic-password", "-s", " padded"], ["-v"], []])
def test_an_item_is_named_once_in_its_one_spelling(ran, argv):
    assert _status(argv) in (400, 403) and ran == []


def test_saving_an_item_never_records_its_value(entry, ran, recorded):
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain-items", "mode": "allow", "agent": "claude-code",
                                               "target": "write/generic/my-tool"}]}
    _call(["add-generic-password", "-U", "-a", "me", "-s", "my-tool", "-w", VALUE])
    assert recorded and all(VALUE not in repr(row) for row in recorded)
    assert all(VALUE not in each.what for each in requests.pending())


def test_the_stand_ins_client_prints_a_reply_that_carries_no_job_and_exits_with_its_code(monkeypatch, capsys):
    from plugins.blackbox.shields.files.sandbox.packages import client
    monkeypatch.setattr(client, "_read", lambda url, path, token="": (200, {"token": "t"}))
    monkeypatch.setattr(client, "_ask", lambda url, path, token, body: (200, {"exit": 44, "out": "", "err": "no such item\n"}))
    assert client.main(["brew-client.py", "http://127.0.0.1:9", "--action", "keychain", "find-generic-password", "-s", "x"]) == 44
    monkeypatch.setattr(client, "_ask", lambda url, path, token, body: (200, {"exit": 0, "out": VALUE + "\n", "err": ""}))
    assert client.main(["brew-client.py", "http://127.0.0.1:9", "--action", "keychain", "find-generic-password", "-w", "-s", "x"]) == 0
    out = capsys.readouterr()
    assert out.out == VALUE + "\n" and "no such item" in out.err


def test_a_machine_that_cannot_run_security_for_an_agent_says_so_and_asks_nobody(monkeypatch):
    monkeypatch.setattr(keychain_items, "run_security", None)
    assert _status(["find-generic-password", "-w", "-s", "Docker Credentials"]) == 501 and requests.pending() == []


# -- honest read-only use goes straight to the system's security (security review A2) ---------------------------------
# What reads no secret item (signing identities, certificates, trust, which keychains exist) worked inside the sandbox
# before the stand-in, and still does: the stand-in hands it to the real ``security`` inside the sandbox, under the
# sandbox's own keychain rule. Setting the search list or the default keychain is not reading.

@pytest.mark.parametrize("argv", [
    ["find-identity", "-v", "-p", "codesigning"], ["find-certificate", "-a", "-c", "Developer ID"], ["verify-cert", "-c", "x.cer"],
    ["show-keychain-info"], ["dump-trust-settings"], ["list-keychains"], ["list-keychains", "-d", "user"], ["default-keychain"],
    ["login-keychain"],
])
def test_read_only_use_passes_straight_through(argv):
    assert keychain_items.pass_through(argv)


@pytest.mark.parametrize("argv", [
    ["find-generic-password", "-s", "x"], ["dump-keychain"], ["export"], ["list-keychains", "-s", "/tmp/evil.keychain"],
    ["default-keychain", "-s", "/tmp/evil.keychain"], ["login-keychain", "-s", "x"], ["unlock-keychain"], [], ["-v"],
])
def test_everything_else_goes_through_blackbox(argv):
    assert not keychain_items.pass_through(argv)


def test_a_read_only_call_that_reaches_blackbox_is_told_to_run_directly(ran):
    with pytest.raises(ShieldApiError) as refused:
        _call(["find-identity", "-v", "-p", "codesigning"])
    assert refused.value.status == 400 and "directly" in refused.value.message and ran == []



# -- B1: an item rule binds the action and the kind, never the name alone --------------------------------------------
# An allow given after the person read "security find-generic-password -s X" must not also let the agent overwrite X,
# delete it, or read an internet password with the same name (a browser-saved password for that host). Writing,
# deleting and internet passwords are asked once each, never allowed for good.

@pytest.mark.parametrize("argv, target", [
    (["find-generic-password", "-w", "-s", "X"], "read/generic/X"), (["find-internet-password", "-s", "X"], "read/internet/X"),
    (["add-generic-password", "-U", "-s", "X", "-w", "v"], "write/generic/X"), (["delete-generic-password", "-s", "X"], "delete/generic/X"),
])
def test_the_target_names_the_action_the_kind_and_the_item(argv, target):
    assert keychain_items.target_of(argv) == target


def test_reading_an_item_allowed_for_good_never_lets_it_be_written_deleted_or_read_as_an_internet_password(entry, ran):
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain-items", "mode": "allow", "agent": "claude-code",
                                               "target": "read/generic/X"}]}
    assert _call(["find-generic-password", "-w", "-s", "X"])["out"] == VALUE + "\n"
    for argv in (["add-generic-password", "-U", "-s", "X", "-w", "v"], ["delete-generic-password", "-s", "X"],
                 ["find-internet-password", "-s", "X"]):
        assert _status(argv) in (423, 403), argv   # asked (or, past the per-minute limit, refused): never run
    assert len(ran) == 1   # only the allowed read ran


@pytest.mark.parametrize("argv", [["add-generic-password", "-U", "-s", "X", "-w", "v"], ["delete-generic-password", "-s", "X"],
                                  ["find-internet-password", "-w", "-s", "X"]])
def test_writing_deleting_and_internet_passwords_are_asked_once_never_for_good(ran, argv):
    from plugins.blackbox.shields.files.sandbox.permissions import answers
    _status(argv)
    [request] = requests.pending()
    assert answers.choices(request) == ["once", "keep-blocked"]


# -- G6: three keychain modes: open, own items only, blocked ------------------------------------------------------------

def test_the_keychain_has_three_modes_and_stays_open_by_default():
    from plugins.blackbox.shields.files.sandbox.permissions import Mode
    keychain = BY_ID["keychain"]
    assert keychain.modes == (Mode.BLOCK, Mode.ASK, Mode.ALLOW) and keychain.default is Mode.ALLOW


@MACOS_KEYCHAIN
def test_blocked_refuses_every_item_the_own_sign_in_and_one_an_item_rule_allows(entry, ran):
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain", "mode": "block"},
                                              {"permission": "keychain-items", "mode": "allow", "agent": "claude-code",
                                               "target": "read/generic/X"}]}
    assert _status(["find-generic-password", "-w", "-s", OWN]) == 403
    assert _status(["find-generic-password", "-w", "-s", "X"]) == 403 and ran == []


def test_own_items_only_serves_the_own_sign_in_and_asks_for_any_other_item(entry, ran):
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain", "mode": "ask"}]}
    assert _call(["find-generic-password", "-w", "-s", OWN])["out"] == VALUE + "\n"
    assert _status(["find-generic-password", "-w", "-s", "X"]) == 423 and len(ran) == 1


def test_a_keychain_refusal_never_offers_to_open_the_whole_keychain_once(monkeypatch, entry):
    """Security review G6 check: in ask mode ("own items only") a keychain refusal goes to the per-item asks of the
    go-between; it never raises a request for the keychain as a whole, whose "Allow once" would start one launch with
    the whole keychain open. Held even once a keychain refusal kind exists (BB-049)."""
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain", "mode": "ask"}]}
    with_kind = dataclasses.replace(BY_ID["keychain"], refusal_kinds=("keychain",))
    monkeypatch.setitem(BY_ID, "keychain", with_kind)
    monkeypatch.setattr(permissions, "PERMISSIONS", tuple(with_kind if each.id == "keychain" else each for each in permissions.PERMISSIONS))
    assert permissions._asked_for("keychain", "claude-code") != "keychain"
    assert permissions.ask("keychain", "claude-code", "s-1", "/", "security find-generic-password") is False
    assert requests.pending() == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux's own answer")
def test_on_linux_the_go_between_says_it_can_not_read_a_keychain_item_and_reads_none():
    """DEC-264, LES-160: Linux has no ``security`` to run for an agent, so every item, its own sign-in included, is
    answered 501 (not supported here), never read, and nobody is asked."""
    assert keychain_items.run_security is None
    assert _status(["find-generic-password", "-w", "-s", OWN]) == 501 and requests.pending() == []


# -- BB-114: an agent's own items, from ONE kernel definition ---------------------------------------------------------

@pytest.mark.parametrize("agent, items", [
    ("claude-code", ["Claude Code", "Claude Code-credentials", "Claude Code-credentials-1a2b3c4d", "Claude Code-write-check",
                     "Claude Code-doctor-probe"]),
    ("codex", ["Codex Auth", "Codex MCP Credentials"]),
    ("gemini-cli", ["gemini-cli-oauth"]),
    ("copilot-cli", ["copilot-cli"]),
])
def test_each_agents_own_keychain_items_come_from_the_agent_catalogue(agent, items):
    from plugins.blackbox.kernel import agent_hosts
    for item in items:
        assert agent_hosts.keychain_items.own_item(agent, item), (agent, item)
    others = [other for other in agent_hosts.keychain_items.OWN_SERVICES if other != agent]
    assert not any(agent_hosts.keychain_items.own_item(other, items[0]) for other in others)   # never another agent's
    assert not agent_hosts.keychain_items.own_item(agent, "Docker Credentials")


@MACOS_KEYCHAIN
@pytest.mark.parametrize("command", ["delete-generic-password", "find-generic-password", "add-generic-password"])
def test_claude_codes_own_claude_code_item_is_its_own_with_no_ask(entry, ran, command):
    """BB-114 (live, bb-test-1221): Claude Code's sign-in deleted its own item "Claude Code" and Blackbox asked about
    "another tool's keychain item". Its own items are read, saved and deleted without asking, on ask and allow."""
    entry["agent_sandbox"] = {"permissions": [{"permission": "keychain", "mode": "ask"}]}
    argv = [command, "-a", "me", "-s", "Claude Code"] + (["-w", "x"] if command.startswith("add-") else [])
    assert _call(argv)["exit"] == 0 and requests.pending() == [] and ran


@MACOS_KEYCHAIN
def test_the_ask_for_another_tools_item_says_it_is_not_the_agents_own(entry, ran):
    assert _status(["find-generic-password", "-w", "-s", "Docker Credentials"]) == 423
    [request] = requests.pending()
    assert "another tool's item" in request.what and "not Claude Code's own" in request.what


@pytest.mark.parametrize("item, own", [
    ("Claude Code-credentials-1a2b3c4d", True),     # its sign-in for a config folder of its own (8 hex of its hash)
    ("Claude Code-9f8e7d6c", True),                 # its API key for such a folder
    ("Claude Code-credentials-anything", False),    # security review Q1: no longer any suffix
    ("Claude Code-credentials-1a2b3c4d5", False), ("Claude Code-credentials-1A2B3C4D", False),
    ("Claude Code-credentials-", False), ("Claude Code-credentials-1a2b3c4d/x", False),
])
def test_claude_codes_config_folder_items_are_its_own_only_in_their_exact_shape(item, own):
    from plugins.blackbox.kernel import agent_hosts
    assert agent_hosts.keychain_items.own_item("claude-code", item) is own
    assert agent_hosts.keychain_items.own_item("codex", item) is False


# -- security review B3: an item name in look-alike letters is shown spelt out ------------------------------------------

LOOKALIKE = "D\u043e\u0441ker Credentials"   # Cyrillic о and с in "Docker"


def test_the_target_words_spell_out_an_item_name_in_other_letters():
    from plugins.blackbox.shields.files.sandbox.permissions.model import target_words
    words = target_words(TARGET_ITEM, f"read/generic/{LOOKALIKE}")
    assert "<U+043E>" in words and "<U+0441>" in words
    assert target_words(TARGET_ITEM, "read/generic/Docker Credentials") == "reading the keychain item “Docker Credentials”"


@MACOS_KEYCHAIN
def test_the_ask_for_an_item_in_other_letters_spells_it_out(entry, ran):
    assert _status(["find-generic-password", "-w", "-s", LOOKALIKE]) == 423
    [request] = requests.pending()
    assert "<U+043E>" in request.what and "<U+0441>" in request.what
