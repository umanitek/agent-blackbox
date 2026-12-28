"""One unfreeze settles the freeze and a second one still only waiting, and a lift is not undone by the helper (BB-412).

After the helper was away, one unfreeze lifted the freeze it held but left a SECOND freeze still waiting for the
helper, which took it the moment it returned — so the Mac froze again. And a freeze lifted here was re-frozen when
the helper came back still holding it. Contracts:

* one unfreeze also drops a freeze still only waiting for the helper, but ONLY if that same release could lift it —
  a local unfreeze never drops an organisation's full freeze;
* a freeze lifted here is remembered: when the helper comes back still holding it, the unfreeze is sent again until
  the helper lifts it;
* the agents' pause is never off while a freeze still stands (no "frozen" with the pause off): not when a returning
  helper lets an older freeze go before it takes the new one, nor when a report arrives before it took an ordinary one;
* a freeze the helper refuses keeps the agents paused, and ends by its own release or when the request lapses.

The freeze lives in the root helper; here we drive its reports (``report_part``) and the waiting requests
(``requests``) directly. Nothing is executed.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields.shield_api import ShieldApiError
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


@pytest.mark.parametrize("returns_holding_a", [True, False])
def test_the_pause_stays_when_a_returning_helper_lets_the_old_freeze_go_before_it_takes_the_new_one(returns_holding_a):
    """The helper took A and went away, the person lifted A here and then asked B. The helper comes back and reports
    that A is over before it holds B: B still stands, so the agents stay paused."""
    _report(FID_A, at=time.time() - 400)                        # stale: the helper is away
    freezing.unfreeze(by="local")
    asked = freezing.freeze("trusted", "local", "again")
    if returns_holding_a:
        _report(FID_A)
    _report(FID_A, frozen=False)
    assert requests.pending_freeze().freeze_id == asked.freeze_id and freezing.freeze_state().frozen
    assert frozen_mark.frozen(), "agents ran while the new freeze still waited for the helper"


def test_a_report_from_before_the_helper_took_a_freeze_does_not_end_the_pause():
    """An ordinary freeze with the helper running: a report already on its way says "not frozen"."""
    _report("", frozen=False)
    asked = freezing.freeze("trusted", "local", "now")
    _report("", frozen=False)
    assert frozen_mark.frozen(), "agents ran although the person had just frozen the computer"
    _report(asked.freeze_id)                                    # the helper takes it
    assert frozen_mark.frozen() and requests.pending_freeze() is None


def test_the_pause_ends_when_the_helper_lifts_the_only_freeze():
    _report(FID_A)
    freezing.unfreeze(by="local")
    assert frozen_mark.frozen(), "paused until the helper confirms"
    _report(FID_A, frozen=False)
    assert not frozen_mark.frozen() and not freezing.freeze_state().frozen


def test_a_freeze_the_helper_refuses_ends_with_the_persons_unfreeze():
    """The helper runs and never takes the freeze: the person's own unfreeze ends it at once, and it stays ended."""
    freezing.freeze("trusted", "local", "refused by the helper")
    _report("", frozen=False)
    assert frozen_mark.frozen() and freezing.freeze_state().frozen
    freezing.unfreeze(by="local")
    _report("", frozen=False)
    assert not frozen_mark.frozen() and not freezing.freeze_state().frozen


def test_an_organisations_freeze_the_helper_refuses_ends_with_its_release_code():
    """An order the helper refuses (expired, say) is never held by it. The person alone can not lift a full freeze, as
    ever; the organisation's release does, decided here, and the agents run again."""
    freezing.freeze("full", "organisation", "incident", release_code_hash=freezing.release_code_hash(CODE), organisation="Acme",
                    command_id="cmd-1", order_expires_at=int(time.time()) - 60, order_signature="0" * 128)
    _report("", frozen=False)
    with pytest.raises(ShieldApiError) as refused:
        freezing.unfreeze(by="local")
    assert refused.value.status == 403 and frozen_mark.frozen()
    freezing.unfreeze(by="code", release_code=CODE)
    _report("", frozen=False)
    assert not frozen_mark.frozen() and not freezing.freeze_state().frozen


def test_a_freeze_nobody_takes_or_lifts_ends_when_its_request_lapses():
    asked = freezing.freeze("full", "organisation", "incident", release_code_hash=freezing.release_code_hash(CODE))
    lapses = asked.since + requests.FREEZE_REQUEST_SECONDS
    _report("", frozen=False, at=lapses - 60)
    assert frozen_mark.frozen()
    _report("", frozen=False, at=lapses + 1)
    assert not frozen_mark.frozen() and not freezing.freeze_state(lapses + 1).frozen
