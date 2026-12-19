"""The Linux store ports stay closed whenever no Blackbox reader may ask the store.

Security finding (LOOP-002 cycle 48, map N1 depth first: the rule store's Linux port boundary,
DEC-140 / BB-039, red-teaming linux/store-ports @ d076ae87ec). ``store_ports_closed`` (Linux sandbox
network rules) closes the node's writable-store ports to every sandboxed agent only while the read
front is "in service", i.e. while its record is believed (``front_port``). Its reason for leaving
them open otherwise is that readers still ask the store then (DEC-141). But ``reader_endpoint``
gives readers NOTHING, never the store, as soon as a front is expected (the install mark) or the
record has a problem. In that state the open ports serve no Blackbox reader, only the agent: a
record that is missing, unreadable, a link, writable by others or naming a wrong port reopens the
unauthenticated store to every sandboxed agent within one plan poll, while the install mark says a
front is meant to be there.

Contract: with the install mark present and no believed record, the store ports are still closed.
With no mark (a machine with no front yet) they stay open, as DEC-141 needs. Red on d076ae87ec.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import store
from plugins.blackbox.shields.files.sandbox.platform.linux import network

STORE = (7878,)


@pytest.fixture
def blackbox_home(tmp_path, monkeypatch):
    home = tmp_path / "bb"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    monkeypatch.setenv("HOME", str(tmp_path))
    return home


def test_with_no_front_expected_the_ports_stay_open_for_the_readers(blackbox_home):
    assert not store.front_expected()
    assert network.store_ports_closed(store.StoreEndpoints(STORE, None)) == ()


def test_a_front_in_service_closes_the_ports(blackbox_home):
    assert network.store_ports_closed(store.StoreEndpoints(STORE, 7900)) == STORE


def test_an_expected_front_whose_record_is_not_believed_keeps_the_ports_closed(blackbox_home):
    (blackbox_home / store.FRONT_EXPECTED_MARK).write_text("{}", encoding="utf-8")
    assert store.front_expected()
    assert network.store_ports_closed(store.StoreEndpoints(STORE, None)) == STORE, \
        "readers get nothing in this state, yet the store is reopened to every sandboxed agent"
