"""Every stored shield entry that is out of force (it can not be read, or it is past its list's limit) is shown on
Settings by its text, safely, with why and a Remove button that takes it out by that text; a save refused at a list's
limit names the entries to remove; and two spellings one list reads as one entry (``a.com``, ``A.com``) never ask the
person about a change that changes nothing (``shields.setting_lists``: ``unreadable``, ``full``, ``StoredLists.fold``).
"""

from __future__ import annotations

import copy
import importlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox import approvals, shields
from plugins.blackbox.kernel import config as config_mod, settings as kernel_settings
from plugins.blackbox.shields.network import mode as network
from plugins.blackbox.shields.network.ssh_access import api as ssh_api
from plugins.blackbox.shields.trader import mode as trader

ssh_settings = importlib.import_module("plugins.blackbox.shields.network.ssh_access.settings")   # the package exports a settings() too
NET, TRADER, FILES = "network-shield", "trader", "file-shield"
ADDRESS = "0x" + "ab" * 20
KEY = {"fingerprint": "SHA256:" + "A" * 43, "kind": "key", "users": [], "label": "laptop"}
BAD_KEY = {"fingerprint": "not-a-fingerprint", "kind": "key"}
#: Each list of the three shields: what is stored, the entry out of force second.
STORED = {
    (NET, "protections"): ["dns", "a-protection-of-tomorrow"],
    (NET, "allow"): ["fine.example", "not a host"],
    (NET, "block"): ["evil.example", "not a host"],
    (NET, "agent_hosts"): ["github.com", "5"],
    (NET, "ssh_allow"): ["192.168.1.0/24", "my laptop"],
    (TRADER, "wallets"): ["metamask", "a-wallet-of-tomorrow"],
    (TRADER, "addresses"): [ADDRESS, "0xshort"],
    (FILES, "protected"): ["~/Taxes", "Documents/x"],
    (FILES, "folders"): ["~/Downloads", "/etc"],
}


@pytest.fixture
def entry(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path.resolve()))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    state: dict = {"mode": "block", "shields": {NET: {"enabled": True, "ssh_level": "flag", "ssh_approved": [copy.deepcopy(KEY), BAD_KEY]},
                                               TRADER: {"enabled": True, "offered": list(trader.supported_wallets())},
                                               FILES: {"enabled": True}}}
    for (shield, option), stored in STORED.items():
        state["shields"][shield][option] = list(stored)
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)

    def persist(updates):
        for shield, section in updates.get("shields", {}).items():
            state["shields"].setdefault(shield, {}).update(section)
        return True
    monkeypatch.setattr(kernel_settings, "_persist", persist)
    return state


def _write(shield: str, section: dict) -> dict:
    return kernel_settings.write_settings({"shields": {shield: section}}, validators=shields.settings_validators())


def _asks(shield: str, section: dict) -> list[str]:
    return approvals.reasons("/api/settings", {"shields": {shield: section}}, approvals.Current.read())


def _unread(shield: str) -> list[dict]:
    return shields.settings_view()[shield]["unreadable"]


@pytest.mark.parametrize("shield, option", list(STORED), ids=lambda value: value)
def test_each_entry_out_of_force_is_shown_by_its_text_with_why(entry, shield, option):
    bad = STORED[(shield, option)][1]
    rows = [row for row in _unread(shield) if row["option"] == option]
    assert [(row["text"], row["shown"]) for row in rows] == [(bad, bad)]
    assert rows[0]["why"].startswith("can not be read as ") and len(rows[0]["why"]) > len("can not be read as ")


@pytest.mark.parametrize("shield, option", list(STORED), ids=lambda value: value)
def test_the_remove_button_takes_out_that_entry_and_asks_where_a_removal_asks(entry, shield, option):
    good, _bad = STORED[(shield, option)]
    row = next(row for row in _unread(shield) if row["option"] == option)
    body = {"remove_unreadable": {option: [row["text"]]}}   # what the page sends
    assert bool(_asks(shield, body)) == (option not in shields.allow_lists()[shield])
    assert _write(shield, body)["ok"]
    assert entry["shields"][shield][option] == [good] and not [row for row in _unread(shield) if row["option"] == option]


def test_hidden_characters_are_shown_and_the_entry_is_named_as_stored(entry):
    hidden = "evil\u202e.example\x1b"
    entry["shields"][NET]["block"] = ["evil.example", hidden]
    row = next(row for row in _unread(NET) if row["option"] == "block")
    assert row["text"] == hidden and "<U+202E>" in row["shown"] and "<U+001B>" in row["shown"] and "\u202e" not in row["shown"]
    assert _write(NET, {"remove_unreadable": {"block": [row["text"]]}})["ok"] and entry["shields"][NET]["block"] == ["evil.example"]


def test_an_entry_past_the_limit_is_shown_as_past_it(entry, monkeypatch):
    monkeypatch.setitem(network.MAX_ENTRIES, "block", 1)
    entry["shields"][NET]["block"] = ["a.example", "b.example"]
    assert [(row["text"], row["why"]) for row in _unread(NET) if row["option"] == "block"] == [("b.example", "past the limit of 1")]


def test_trader_names_the_wallets_and_addresses_it_can_not_read(entry):
    problems = trader.current().problems
    assert any("wallets[1]" in problem for problem in problems) and any("addresses[1]" in problem for problem in problems)


@pytest.mark.parametrize("shield, option, limit", [(NET, "block", "MAX_ENTRIES"), (TRADER, "addresses", "MAX_WALLET_ADDRESSES"),
                                                   (FILES, "protected", "MAX_PROTECTED")], ids=lambda value: str(value))
def test_a_save_refused_at_the_limit_names_the_entry_to_remove(entry, monkeypatch, shield, option, limit):
    from plugins.blackbox.shields.files import mode as files
    good, bad = STORED[(shield, option)]
    if shield == NET:
        monkeypatch.setitem(network.MAX_ENTRIES, option, 2)
    else:
        monkeypatch.setattr(trader if shield == TRADER else files, limit, 2)
    new = {"block": "new.example", "addresses": "0x" + "c" * 40, "protected": "~/Other"}[option]
    refused = _write(shield, {option: [good, new]})
    assert not refused["ok"] and "full (2)" in refused["errors"][0] and bad in refused["errors"][0] and "Remove button" in refused["errors"][0]


def test_file_shield_says_when_the_entry_itself_is_wrong(entry):
    refused = _write(FILES, {"protected": ["~/Taxes", "not a path"]})
    assert not refused["ok"] and "each written from ~/ or /" in refused["errors"][0] and "full" not in refused["errors"][0]


def test_the_ssh_panel_shows_the_approved_entry_out_of_force_and_removes_it(entry):
    rows = ssh_api.view()["unreadable"]
    assert len(rows) == 1 and "not-a-fingerprint" in rows[0]["shown"] and rows[0]["why"].startswith("can not be read as")
    ssh_api._settings_write({"remove_unreadable": [rows[0]["text"]]})
    assert entry["shields"][NET]["ssh_approved"] == [KEY] and ssh_api.view()["unreadable"] == []


def test_the_ssh_approved_list_refused_at_its_limit_names_the_entry(entry, monkeypatch):
    monkeypatch.setattr(ssh_settings, "MAX_LOCAL_ENTRIES", 2)
    monkeypatch.setattr(ssh_settings, "APPROVED_RULE", ssh_settings.APPROVED_RULE.__class__(str, 2, name=ssh_settings._listed_text, opens=True))
    other = {"fingerprint": "SHA256:" + "B" * 43, "kind": "key", "users": [], "label": "phone"}
    with pytest.raises(ssh_settings.SettingsRefused, match="not-a-fingerprint"):
        ssh_settings.save_settings("flag", [*ssh_settings.settings().entries, other])


@pytest.mark.parametrize("option, stored, sent", [("block", "evil.example", "EVIL.example"), ("allow", "fine.example", "Fine.Example.")])
def test_two_spellings_of_one_entry_ask_nothing(entry, option, stored, sent):
    assert _asks(NET, {option: [sent]}) == [], "the same entry: nothing is turned down"
    added = _asks(NET, {option: [sent, "other.example"]})
    assert added == [] if option == "block" else len(added) == 1 and "other.example" in added[0] and stored not in added[0]


# ------------------------------------------------------------------ the Settings page, drawn in Node

RENDER = Path(__file__).with_name("shields_settings_render.mjs")
SHIELDS_JS = Path(__file__).parents[2] / "plugins" / "blackbox" / "dashboard" / "static" / "shields.js"
NODE = shutil.which("node")
PAGE_VIEW = {NET: {"mode": {"enabled": True, "block": ["evil.example"]},
                   "fields": [{"key": "enabled", "kind": "toggle", "label": "Engage"}, {"key": "block", "kind": "lines", "label": "Blocked hosts"}],
                   "unreadable": [{"option": "block", "text": "<img src=x onerror=alert(1)>", "shown": "<img src=x onerror=alert(1)>",
                                   "why": "can not be read as a domain or IP address"}]}}


def _draw(tmp_path: Path, edit: dict | None = None) -> dict:
    (tmp_path / "view.json").write_text(json.dumps(PAGE_VIEW), encoding="utf-8")
    command = [NODE, str(RENDER), str(SHIELDS_JS), str(tmp_path / "view.json")]
    if edit is not None:
        (tmp_path / "edit.json").write_text(json.dumps(edit), encoding="utf-8")
        command.append(str(tmp_path / "edit.json"))
    result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    return json.loads(result.stdout)


@pytest.mark.skipif(NODE is None, reason="node draws the Settings page")
def test_the_page_shows_each_entry_escaped_with_why_and_a_remove_button(tmp_path):
    drawn = _draw(tmp_path)["settings"]
    assert "&lt;img src=x onerror=alert(1)&gt;" in drawn and "<img" not in drawn
    assert "Blocked hosts · can not be read as a domain or IP address" in drawn and 'data-unread-index="0"' in drawn


@pytest.mark.skipif(NODE is None, reason="node draws the Settings page")
def test_its_remove_button_sends_the_entry_as_stored_and_nothing_else(tmp_path):
    drawn = _draw(tmp_path, {"remove": {"id": NET, "index": 0}})
    assert drawn["posted"] == [{"url": "/api/settings", "body": {"shields": {NET: {"remove_unreadable": {"block": ["<img src=x onerror=alert(1)>"]}}}}}]


# ------------------------------------------------------------------ approvals compare as the save does

def test_a_protected_item_that_became_a_link_is_never_dropped_unasked(entry, tmp_path):
    """The save matches File Shield's items by their stored text, never the place a link leads to: a body
    that names the link's target instead of the link drops the link, and that is asked."""
    home = tmp_path.resolve()
    (home / "Other").mkdir()
    (home / "Notes").symlink_to(home / "Other")
    entry["shields"][FILES]["protected"] = ["~/Notes"]
    asked = _asks(FILES, {"protected": ["~/Other"]})
    assert any("~/Notes" in reason for reason in asked), asked


def test_two_items_that_lead_to_one_place_are_each_asked_about(entry, tmp_path):
    home = tmp_path.resolve()
    (home / "Taxes").mkdir()
    (home / "Taxes-link").symlink_to(home / "Taxes")
    entry["shields"][FILES]["protected"] = ["~/Taxes", "~/Taxes-link"]
    for kept, dropped in (("~/Taxes", "~/Taxes-link"), ("~/Taxes-link", "~/Taxes")):
        asked = _asks(FILES, {"protected": [kept]})
        assert any(dropped in reason for reason in asked), (kept, asked)


def test_an_ssh_entry_out_of_force_is_shown_readably_and_still_removed_by_it(entry):
    row = ssh_api.view()["unreadable"][0]
    assert row["shown"] == '{"fingerprint": "not-a-fingerprint", "kind": "key"}' and "'" not in row["shown"]
    ssh_api._settings_write({"remove_unreadable": [row["text"]]})
    assert entry["shields"][NET]["ssh_approved"] == [KEY]
