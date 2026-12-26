"""The engine's SSH read (``engine.network.ssh``: the SDK, ``/api/v1`` and the Network Shield page) of what the helper
really reported (live round 2026-12-25, High): it listed no key, said none waited and called the list complete while
three keys could log in.

Contracts, from a helper report taken by the real reader through the real shield endpoint, never a hand-made view:
every key is listed and each unapproved one is counted as waiting; a key list that is missing or can not be read is
could-not-tell, never complete (LES-159).
"""

from __future__ import annotations

import time

import pytest

from _blackbox_loader import load_blackbox

network_mode = load_blackbox("shields.network.mode")
report_part = load_blackbox("shields.network.ssh_access.report_part")
ssh_api = load_blackbox("shields.network.ssh_access.api")
engine_network = load_blackbox("engine.network")
json_values = load_blackbox("kernel.json_values")

PRINTS = ["SHA256:" + letter * 43 for letter in "ABC"]


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setattr(network_mode, "stored_section", dict)
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=False))
    monkeypatch.setattr(ssh_api, "sessions", lambda *_: ())   # this machine's own logins are not the test's


def _reported(complete: bool = True, reason: str = "") -> None:
    now = time.time()
    keys = [{"user": "ops", "fingerprint": found, "key_type": "ssh-ed25519", "comment": f"key {n}",
             "file": "/home/ops/.ssh/authorized_keys", "cert_authority": False} for n, found in enumerate(PRINTS)]
    report_part.record(report_part.validate({"level": "flag", "freeze": None, "inventory": {
        "keys": keys, "complete": complete, "reason": reason, "read_at": int(now)}}, now), now)


def test_every_key_that_can_log_in_is_listed_and_counted_as_waiting():
    _reported()
    read = engine_network.ssh()
    assert [key.fingerprint for key in read.keys] == PRINTS and {key.user for key in read.keys} == {"ops"}
    assert (read.keys_waiting, read.keys_complete) == (3, True)


def test_a_list_the_helper_could_not_read_whole_is_said_with_the_keys_it_found():
    _reported(complete=False, reason="one file could not be read")
    read = engine_network.ssh()
    assert (len(read.keys), read.keys_complete, read.keys_reason) == (3, False, "one file could not be read")


def test_before_any_report_the_list_is_not_complete():
    read = engine_network.ssh()
    assert read.keys == () and not read.keys_complete and read.keys_reason


@pytest.mark.parametrize("inventory", [None, {}, {"complete": True}, {"keys": None, "complete": True},
                                       {"keys": {"a": 1}, "complete": True}, {"keys": "x", "complete": True},
                                       {"keys": []}, {"keys": [], "complete": "yes"}])
def test_a_key_list_that_can_not_be_read_is_never_complete(inventory):
    read = engine_network.ssh_record({"inventory": inventory})
    assert read.keys == () and read.keys_complete is False and read.keys_reason


def test_a_list_kept_as_a_tuple_reads_as_the_list_it_is():
    """A shield called in this process answers with its records' own tuples; over HTTP the same answer is a list."""
    assert json_values.json_list(("a", "b")) == ["a", "b"]
    assert json_values.json_rows(dict, ({"a": 1}, {"b": 2})) == ({"a": 1}, {"b": 2})
    assert all(json_values.json_list(value) == [] for value in (None, "ab", {"a": 1}, 3))
