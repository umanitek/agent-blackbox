"""One rule for every shield's lists (``shields.setting_lists.saved_lists``): a save never changes an entry
it was not asked to change. What can not be read stays stored, exactly as it is, and stays out of force;
it goes only when the request takes it out by its text, which is a removal and asks where removals do.
"""

from __future__ import annotations

import copy

import pytest

from plugins.blackbox import approvals, shields
from plugins.blackbox.kernel import config as config_mod, settings as kernel_settings
from plugins.blackbox.shields.network import mode as network
from plugins.blackbox.shields.network.ssh_access.settings import save_settings as save_ssh, settings as ssh
from plugins.blackbox.shields.trader import mode as trader

NET, TRADER = "network-shield", "trader"
ADDRESS, OTHER = "0x" + "Ab" * 20, "0x" + "c" * 40
KEY = {"fingerprint": "SHA256:" + "A" * 43, "kind": "key", "users": [], "label": "laptop"}
BAD_KEY = {"fingerprint": "not-a-fingerprint", "kind": "key"}
#: Each list option of both shields: what is stored (the entry that can not be read second), and a new entry to add.
STORED = {
    (NET, "protections"): (["DNS", "a-protection-of-tomorrow"], "firewall"),
    (NET, "lists"): ([], ""),
    (NET, "allow"): (["Fine.example", "not a host"], "new.example"),
    (NET, "block"): (["Evil.example.", "not a host"], "new.example"),
    (NET, "agent_hosts"): (["GitHub.com", 5], "new.example"),
    (NET, "ssh_allow"): (["192.168.1.7/24", "my laptop"], "10.0.0.1"),
    (TRADER, "wallets"): (["MetaMask", "a-wallet-of-tomorrow"], "phantom"),
    (TRADER, "addresses"): ([ADDRESS, "0xshort"], OTHER),
}
LISTS = [key for key, (stored, _) in STORED.items() if stored]


@pytest.fixture
def entry(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path.resolve()))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    state: dict = {"mode": "block", "shields": {NET: {"enabled": True, "ssh_level": "flag", "ssh_approved": [copy.deepcopy(KEY), BAD_KEY]},
                                               TRADER: {"enabled": True, "offered": list(trader.supported_wallets())}}}
    for (shield, option), (stored, _) in STORED.items():
        state["shields"][shield][option] = list(stored)
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)

    def persist(updates):
        for shield, section in updates.get("shields", {}).items():
            state["shields"].setdefault(shield, {}).update(section)
        return True
    monkeypatch.setattr(kernel_settings, "_persist", persist)
    return state


def _save(shield: str, section: dict) -> dict:
    result = kernel_settings.write_settings({"shields": {shield: section}}, validators=shields.settings_validators())
    assert result["ok"], result["errors"]
    return result


def _asks(shield: str, section: dict) -> list[str]:
    return approvals.reasons("/api/settings", {"shields": {shield: section}}, approvals.Current.read())


def _view(shield: str) -> dict:
    return shields.settings_view()[shield]["mode"]


@pytest.mark.parametrize("shield", [NET, TRADER])
def test_a_save_that_names_no_list_touches_none(entry, shield):
    before = copy.deepcopy(entry["shields"][shield])
    _save(shield, {"enabled": True})
    assert {key: value for key, value in entry["shields"][shield].items() if key in before} == before


@pytest.mark.parametrize("shield, option", LISTS, ids=lambda value: value)
def test_adding_and_removing_keep_the_entry_that_can_not_be_read(entry, shield, option):
    (good, bad), new = STORED[(shield, option)]
    shown = _view(shield)[option]
    assert len(shown) == 1 and bad not in shown, "only what can be read is in force"
    _save(shield, {option: [*shown, new]})
    assert entry["shields"][shield][option] == [good, bad, new]
    _save(shield, {option: [new]})
    assert entry["shields"][shield][option] == [bad, new] and _view(shield)[option] == [new]


def test_the_lists_as_the_page_reads_them_save_unchanged_and_ask_nothing(entry):
    before = copy.deepcopy(entry["shields"])
    for shield in (NET, TRADER):
        section = {key: value for key, value in _view(shield).items() if key != "problems"}
        assert _asks(shield, section) == []
        _save(shield, section)
        assert {key: entry["shields"][shield][key] for key in before[shield]} == before[shield]


@pytest.mark.parametrize("shield, option", LISTS, ids=lambda value: value)
def test_taking_it_out_on_purpose_is_a_removal(entry, shield, option):
    (good, bad), _ = STORED[(shield, option)]
    body = {"remove_unreadable": {option: [str(bad)]}}
    asked = _asks(shield, body)
    assert bool(asked) == (option not in shields.allow_lists()[shield]) and all(str(bad) in reason for reason in asked)
    _save(shield, body)
    assert entry["shields"][shield][option] == [good] and "remove_unreadable" not in entry["shields"][shield]


def test_the_ssh_access_panel_keeps_its_own_and_every_other_list(entry):
    before = copy.deepcopy(entry["shields"][NET])
    other = {"fingerprint": "SHA256:" + "B" * 43, "kind": "key", "users": [], "label": "phone"}
    save_ssh("flag", [*ssh().entries, other])
    section = entry["shields"][NET]
    assert section["ssh_approved"][0] == KEY and section["ssh_approved"][1] == BAD_KEY and len(section["ssh_approved"]) == 3
    assert {key: section[key] for key in before if key != "ssh_approved"} == {key: before[key] for key in before if key != "ssh_approved"}
    assert [each.label for each in ssh().entries] == ["laptop", "phone"], "it approves nobody"


def test_the_legacy_wallet_keys_move_over_whole(entry):
    del entry["shields"][TRADER]
    entry.update(wallet_protection=True, protected_wallets=["MetaMask", "a-wallet-of-tomorrow"], wallet_addresses=[ADDRESS, "0xshort"])
    guarded = trader.wallets(trader.current())
    _save(TRADER, {"enabled": True})
    section = entry["shields"][TRADER]
    assert section["wallets"][:2] == ["MetaMask", "a-wallet-of-tomorrow"]
    assert section["addresses"] == [ADDRESS, "0xshort"] and trader.wallets(trader.current()) == guarded


def test_the_sandbox_default_keeps_an_agent_it_does_not_know(entry, monkeypatch):
    from plugins.blackbox.shields.files import sandbox
    from plugins.blackbox.shields.files.sandbox import defaults
    entry["shields"]["file-shield"] = {"enabled": True, "sandboxed": ["an-agent-of-tomorrow"], "protected": ["not a path"]}
    monkeypatch.setattr(defaults.platform, "unavailable", lambda: None)
    monkeypatch.setattr(defaults, "detected", lambda _home: ["codex"])
    monkeypatch.setattr(sandbox, "sync", dict)
    assert defaults.apply("on") == ["codex"]
    section = entry["shields"]["file-shield"]
    assert section["sandboxed"] == ["an-agent-of-tomorrow", "codex"] and section["protected"] == ["not a path"]


@pytest.mark.parametrize("option", ["allow", "block"])
def test_a_value_that_is_no_list_is_kept_and_never_comes_into_force(entry, option):
    entry["shields"][NET][option] = "lone.example"
    _save(NET, {option: ["new.example"]})
    assert network.option(network.current(), option) == ("new.example",) and "lone.example" in str(entry["shields"][NET][option])


def test_an_allowed_host_past_the_limit_never_comes_into_force_by_itself(entry, monkeypatch):
    monkeypatch.setitem(network.MAX_ENTRIES, "allow", 2)
    entry["shields"][NET]["allow"] = ["a.example", "b.example", "c.example"]
    _save(NET, {"allow": ["a.example", "b.example"]})
    assert entry["shields"][NET]["allow"] == ["a.example", "b.example", "c.example"]
    refused = kernel_settings.write_settings({"shields": {NET: {"allow": ["a.example"]}}}, validators=shields.settings_validators())
    assert not refused["ok"] and "c.example" in refused["errors"][0] and "Remove" in refused["errors"][0]
    assert network.option(network.current(), "allow") == ("a.example", "b.example")


@pytest.mark.parametrize("shield, option, limits", [(NET, "block", "MAX_ENTRIES"), (TRADER, "addresses", "MAX_WALLET_ADDRESSES")])
def test_a_new_entry_never_pushes_a_stored_one_past_the_limit(entry, monkeypatch, shield, option, limits):
    (good, bad), new = STORED[(shield, option)]
    if shield == NET:
        monkeypatch.setitem(network.MAX_ENTRIES, option, 2)
    else:
        monkeypatch.setattr(trader, limits, 2)
    full = kernel_settings.write_settings({"shields": {shield: {option: [*_view(shield)[option], new]}}}, validators=shields.settings_validators())
    assert not full["ok"] and str(bad) in full["errors"][0] and "Remove" in full["errors"][0] and entry["shields"][shield][option] == [good, bad]


def test_a_choice_that_is_not_known_never_keeps_the_others_from_being_chosen(entry):
    _save(NET, {"protections": list(network.PROTECTIONS)})
    assert sorted(network.protections(network.current())) == sorted(network.PROTECTIONS)
