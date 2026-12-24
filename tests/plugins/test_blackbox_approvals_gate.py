"""``approvals.GATE``: the held changes as callers outside the approvals package use them (engine SDK I1: approvals).

Contracts: the gate reads the store current at each call (a swapped ``approvals.STORE`` is the one it reads); a
challenge names the root-held folder, never one a caller chose; a change is confirmed only when root's proof for that
challenge is there; nothing to confirm, or a contested pairing, is said so.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import approvals


@pytest.fixture
def store(monkeypatch):
    fresh = approvals.Approvals()
    monkeypatch.setattr(approvals, "STORE", fresh)
    return fresh


def test_the_gate_reads_the_store_of_the_moment(store):
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Turns Block mode off"])
    assert [each.id for each in approvals.GATE.waiting()] == [held.id] and approvals.GATE.get(held.id) is not None
    assert approvals.GATE.get("no-such-id") is None and not approvals.GATE.denied(held.id)


def test_a_challenge_names_the_root_held_folder_and_confirming_needs_roots_proof(store, monkeypatch):
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Turns Block mode off"])
    step = approvals.GATE.challenge(held.id)
    assert step.nonce and step.folder == str(approvals.terminal.ROOT_FOLDER)
    seen = []
    monkeypatch.setattr(approvals.terminal, "proved", lambda folder, rid, nonce: seen.append((folder, rid)) or False)
    assert approvals.GATE.confirm(held.id) is False and seen == [(approvals.terminal.ROOT_FOLDER, held.id)]
    other = store.hold("/api/settings", b'{"mode":"block"}', ["Turns Block mode on"])   # a challenge is spent once
    second = approvals.GATE.challenge(other.id)
    monkeypatch.setattr(approvals.terminal, "proved", lambda folder, rid, nonce: nonce == second.nonce)
    assert approvals.GATE.confirm(other.id) is True


def test_nothing_to_confirm_is_said_so(store):
    with pytest.raises(approvals.NotConfirmable):
        approvals.GATE.challenge("no-such-id")
