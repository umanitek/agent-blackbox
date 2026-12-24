"""A proof or a ticket's proof that is not ASCII is refused, never raised as a TypeError (BB-150).

``hmac.compare_digest`` raises ``TypeError`` on a ``str`` holding a character outside ASCII. The approvals store
compared a pairing's proof as it came (``pair``, ``hold_pair``), and the Set up ticket's stored proof was compared the
same way (``kernel.root_ticket.take``), so such a value escaped as an error (a 500 on ``POST /api/v1/pairing``) instead
of the refusal any other wrong proof gets. Every one now compares through ``kernel.secret_compare.same_secret``.
"""

from __future__ import annotations

import json
import os

from plugins.blackbox import approvals
from plugins.blackbox.kernel import root_ticket

KEY = bytes([5] * 32)
NOT_ASCII = "é" * 64


def _caller() -> approvals.Caller:
    return approvals.Caller("/Applications/Companion.app", False, None, None)


def test_a_pairing_proof_out_of_ascii_is_refused():
    store = approvals.Approvals()
    store._key = KEY   # paired already: a new key must prove the one in force (tests may reach the store's internals)
    new_key = (bytes([6] * 32)).hex()
    assert store.pair(new_key, NOT_ASCII, caller=_caller()) is False
    assert store.hold_pair(new_key, NOT_ASCII, caller=_caller()) is None


def test_a_set_up_ticket_whose_proof_is_out_of_ascii_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    helper = root_ticket.Release("1.10.0", "ab" * 32, "blackbox-netd-darwin-arm64")
    ticket = root_ticket.ticket_file()
    ticket.parent.mkdir(parents=True)
    ticket.write_text(json.dumps({"action": "install", "version": helper.version, "sha256": helper.sha256,
                                  "proof": NOT_ASCII, "expires": 4_000_000_000}), encoding="utf-8")
    os.chmod(ticket, 0o600)
    why = root_ticket.take("install", helper, "the click's secret")
    assert "not the one the dashboard's Set up wrote" in why
