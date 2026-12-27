"""One unfreeze settles the freeze and a second one still only waiting, and a lift is not undone by the helper (BB-412).

After the helper was away, one unfreeze lifted the freeze it held but left a SECOND freeze still waiting for the
helper, which took it the moment it returned — so the Mac froze again. And a freeze lifted here was re-frozen when
the helper came back still holding it. Contracts:

* one unfreeze also drops a freeze still only waiting for the helper, but ONLY if that same release could lift it —
  a local unfreeze never drops an organisation's full freeze;
* a freeze lifted here is remembered: when the helper comes back still holding it, the unfreeze is sent again until
  the helper lifts it;
* the agents' pause is never off while a freeze still stands (no "frozen" with the pause off).

The freeze lives in the root helper; here we drive its reports (``report_part``) and the waiting requests
(``requests``) directly. Nothing is executed.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields.network.ssh_access import freezing, frozen_mark, report_part, requests
from plugins.blackbox.shields.network.ssh_access.model import FreezeState

FID_A = "a" * 32
FID_B = "b" * 32
CODE = "SECRET-CODE-1234"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    (tmp_path / "bb" / "network-shield").mkdir(parents=True)
    return tmp_path


def _report(fid: str, *, level: str = "trusted", by: str = "auto", frozen: bool = True, at: float | None = None,
            answered: tuple[str, ...] = ()) -> None:
    """Record a helper report that holds (or no longer holds) freeze *fid*, dated *at* (default now); *answered*: the
    unfreeze request ids the helper acted on."""
    at = time.time() if at is None else at
    freeze = {"supported": True, "applied": frozen, "in_effect": frozen, "error": None, "frozen": frozen,
              "freeze_id": fid, "level": level, "by": by, "reason": "r", "trigger": "", "since": 1000.0,
              "auto_release_at": 0, "organisation": ""}
    part = report_part.validate({"level": "strict" if frozen else "flag", "answered": list(answered),
                                 "control": {"supported": True, "applied": True, "in_effect": True, "error": None},
                                 "freeze": freeze}, at)
    report_part.record(part, at)


def _waiting(fid: str, level: str, *, code_hash: str = "", organisation: str = "") -> None:
    """Put a freeze still only waiting for the helper (a second freeze, e.g. an organisation's ordered full one)."""
    state = FreezeState(frozen=True, freeze_id=fid, level=level, by="organisation" if organisation else "auto",
                        reason="", trigger="", since=time.time(), auto_release_at=0.0, organisation=organisation, in_effect=False)
    requests.ask_freeze(state, code_hash, "", ())


def _unfreeze_sent_for(fid: str) -> bool:
    return (requests.plan_requests()["unfreeze"] or {}).get("freeze_id") == fid


def test_one_unfreeze_drops_a_second_trusted_freeze_still_waiting():
    """The BB-412 case: the helper holds A, B waits behind it; one local unfreeze lifts A and drops B, so when the
    helper lifts A the Mac does not freeze again on B."""
    _report(FID_A, level="trusted")
    _waiting(FID_B, "trusted")
    freezing.unfreeze(by="local")
    assert _unfreeze_sent_for(FID_A)                        # the held freeze is being lifted
    assert requests.pending_freeze() is None, "the waiting freeze is dropped by the same release"
    _report(FID_A, frozen=False)                            # the helper lifts A and reports no freeze
    assert freezing.freeze_state().frozen is False and not frozen_mark.frozen()   # it does not freeze again on B


def test_a_local_unfreeze_never_drops_a_waiting_full_organisation_freeze():
    """The review's check: a local unfreeze lifts the trusted freeze it can, but leaves an organisation's full freeze
    that only its own release could lift."""
    _report(FID_A, level="trusted")
    _waiting(FID_B, "full", code_hash=freezing.release_code_hash(CODE), organisation="Acme")
    freezing.unfreeze(by="local")
    waiting = requests.pending_freeze()
    assert waiting is not None and waiting.freeze_id == FID_B and waiting.level == "full"


def test_the_release_that_lifts_the_full_freeze_drops_it_while_waiting_too():
    """An unfreeze with the full freeze's own release code drops it even while it only waits for the helper."""
    _report(FID_A, level="trusted")
    _waiting(FID_B, "full", code_hash=freezing.release_code_hash(CODE), organisation="Acme")
    freezing.unfreeze(by="code", release_code=CODE)
    assert requests.pending_freeze() is None


def test_a_freeze_lifted_here_is_lifted_again_when_the_helper_comes_back_holding_it():
    """BB-412 part 1: the helper took A then went away; the person lifts A here; the helper returns still holding A —
    the unfreeze is sent again, and once the helper lifts A the remembered lift is done."""
    _report(FID_A, level="trusted", at=time.time() - 10_000)   # a stale report: the helper is away
    assert freezing.freeze_state().frozen and not report_part.helper_holds(FID_A)
    freezing.unfreeze(by="local")                               # lifted here, with no helper to ask
    assert requests.remembered_lift(FID_A) is not None
    _report(FID_A, level="trusted")                             # the helper comes back, still holding A
    assert _unfreeze_sent_for(FID_A), "the unfreeze is sent to the returned helper automatically"
    _report(FID_A, frozen=False)                                # the helper acts on it and reports no freeze
    assert requests.remembered_lift(FID_A) is None              # the remembered lift is done


def test_a_lift_is_not_re_sent_when_an_order_raised_the_freeze_to_full():
    """The review's CHANGES: the helper took a trusted freeze and went away; the person lifts it here; an organisation's
    order raises the held freeze to FULL keeping its id and the helper returns with it. A local lift can not lift a
    full freeze, so it is NOT sent again (it would be refused every report), and the remembered lift is forgotten."""
    _report(FID_A, level="trusted", at=time.time() - 10_000)   # stale: the helper is away
    freezing.unfreeze(by="local")
    assert requests.remembered_lift(FID_A) is not None
    _report(FID_A, level="full")                               # the helper returns, the freeze now full (raised by an order)
    assert (requests.plan_requests()["unfreeze"] or {}).get("freeze_id") != FID_A, "no local lift is re-sent for the full freeze"
    assert requests.remembered_lift(FID_A) is None, "the stale local lift is forgotten"


def test_an_answered_lift_is_not_sent_again():
    """The review's CHANGES: once the helper has answered the lift (acted on its request) and still holds the freeze, it is
    not sent again — so a refused lift does not loop, report after report."""
    _report(FID_A, level="trusted", at=time.time() - 10_000)
    freezing.unfreeze(by="local")
    request_id = requests.remembered_lift(FID_A)["request_id"]
    _report(FID_A, level="trusted")                            # helper back holding it: the lift is (re-)sent
    assert _unfreeze_sent_for(FID_A)
    _report(FID_A, level="trusted", answered=(request_id,))    # the helper answered that request, still holds the freeze
    assert requests.remembered_lift(FID_A) is None and not _unfreeze_sent_for(FID_A), "it is not sent again"


def test_the_pause_is_not_left_off_while_a_full_freeze_still_stands():
    """BB-412 part 3: the helper held trusted A and went stale, a full organisation B waits; a local unfreeze lifts A
    but B stands, so the Mac still reads frozen AND the agents stay paused — never 'frozen' with the pause off."""
    _report(FID_A, level="trusted", at=time.time() - 10_000)    # stale: the helper is away
    _waiting(FID_B, "full", code_hash=freezing.release_code_hash(CODE), organisation="Acme")
    freezing.unfreeze(by="local")
    assert freezing.freeze_state().frozen, "the full freeze still stands"
    assert frozen_mark.frozen(), "the agents are still paused — the pause is not left off while frozen"
