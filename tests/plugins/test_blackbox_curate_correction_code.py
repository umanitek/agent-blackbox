"""The confirmation code a correction shows still signs it a moment later (BB-017).

``blackbox curate correct`` shows the correction and its code, and the curator runs the command
again with ``--code``. The code hashed the whole payload, signing time included (``decidedAt``, to
the second), so the second run built a different payload: any curator who took more than a second
to type the code was told "the typed code does not match this content" (seen as a flake under
load in ``test_blackbox_batch_publisher``). The code now binds what the curator reviews; the
signing time is still signed, stamped by the run that signs.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from plugins.blackbox.curate.proposals.proposal import ProposalStore
from plugins.blackbox.curate.publishing import commands as correction_verbs
from plugins.blackbox.curate.publishing import correction_rows
import test_blackbox_batch_publisher as publisher_tests
from test_blackbox_batch_publisher import LEGACY_8888, _args, _lookup, _shown_code, _verified_ctx
from test_blackbox_curate import FakeNode, _machine

curators = publisher_tests.curators   # the 2-of-3 curator list fixture, shared

FIRST = datetime(2031, 3, 4, 10, 0, 0, tzinfo=UTC)


@pytest.fixture
def clock(monkeypatch):
    """The correction payload's clock, moved on by hand: ``clock.now`` is what it reads."""
    state = type("Clock", (), {"now": FIRST})()

    class Moved(datetime):
        @classmethod
        def now(cls, tz=None):
            return state.now

    monkeypatch.setattr(correction_rows, "datetime", Moved)
    return state


def _show_then_sign(monkeypatch, tmp_path, capsys, curators, clock, **signing_args):
    _machine(monkeypatch, tmp_path, "A", curators.a)
    store, ctx, lookup = ProposalStore(), _verified_ctx(FakeNode(), curators.manifest), _lookup({"ioc:ip:8.8.8.8": (LEGACY_8888,)})
    assert correction_verbs.cmd_correct(_args(), context=ctx, lookup=lookup, store=store) == 2
    code = _shown_code(capsys.readouterr().out)
    clock.now = FIRST + timedelta(seconds=40)   # the curator reads it and types the code
    status = correction_verbs.cmd_correct(_args(code=code, **signing_args), context=ctx, lookup=lookup, store=store)
    return status, store


def test_the_shown_code_still_signs_after_the_curator_took_a_moment(monkeypatch, tmp_path, capsys, curators, clock):
    status, store = _show_then_sign(monkeypatch, tmp_path, capsys, curators, clock)
    assert status == 0, capsys.readouterr().out
    [proposal] = store.all()
    payload = proposal.parsed().payload
    assert payload["decidedAt"] == (FIRST + timedelta(seconds=40)).isoformat()   # still signed: when it was signed
    assert payload["identifier"] == "ioc:ip:8.8.8.8" and LEGACY_8888 in payload["targetSubjects"]


def test_the_shown_code_does_not_sign_a_different_reason(monkeypatch, tmp_path, capsys, curators, clock):
    status, store = _show_then_sign(monkeypatch, tmp_path, capsys, curators, clock, reason="a different reason")
    assert status == 2 and store.all() == []
    assert "does not match" in capsys.readouterr().out
