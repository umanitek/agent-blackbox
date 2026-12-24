"""``blackbox forget-agent <name>`` (engine SDK I4; the re-trust control of P7): it asks the engine through the bundled
SDK client, and a held re-trust waits for the person's ``blackbox approve`` — never applied unconfirmed.

Contracts: applied at once → 0 and says so; held → tells the person how to confirm, waits, then 0; no such name → 1;
refused or expired → 1, the name stays bound; the judge always holds a re-trust (it is a loosening).
"""

from __future__ import annotations

import io

from _blackbox_loader import load_blackbox

command = load_blackbox("approvals.forget_agent_command")
approvals = load_blackbox("approvals")
sdk = load_blackbox("kernel.bundled_sdk").client()


class _Change:
    def __init__(self, applied, then=None, refusal=None):
        self.applied, self.then, self.refusal, self.waited = applied, then, refusal, False

    def wait(self, timeout):
        self.waited = True
        if self.refusal:
            raise self.refusal
        return self.then


class _Owner:
    def __init__(self, change=None, missing=False):
        self.change, self.missing, self.asked = change, missing, []
        self.agents = self

    def forget(self, ident):
        self.asked.append(ident)
        if self.missing:
            raise sdk.errors.NotFound("no custom agent by that name is bound", code="not_found")
        return self.change


def test_a_held_re_trust_waits_for_the_persons_approve():
    held = _Change(False, then=_Change(True))
    out = io.StringIO()
    assert command.forget_agent("my-bot", out, bb=_Owner(held)) == 0 and held.waited
    assert "blackbox approve" in out.getvalue() and "Forgotten" in out.getvalue()


def test_refused_unknown_and_applied():
    out = io.StringIO()
    denied = _Change(False, refusal=sdk.errors.ApprovalDenied("the person said no", code="approval_denied"))
    assert command.forget_agent("my-bot", out, bb=_Owner(denied)) == 1 and "stays bound" in out.getvalue()
    assert command.forget_agent("ghost", io.StringIO(), bb=_Owner(missing=True)) == 1
    owner = _Owner(_Change(True))
    assert command.forget_agent("my-bot", io.StringIO(), bb=owner) == 0 and owner.asked == ["custom:my-bot"]


def test_the_judge_always_holds_a_re_trust():
    verdict = approvals.judge(approvals.CUSTOM_FORGET_ROUTE, {"name": "my-bot"}, approvals.Current())
    assert verdict.reasons and "custom:my-bot" in str(verdict.reasons[0])


def test_a_re_trust_still_held_when_the_wait_ends_is_not_forgotten():
    """``Change.wait`` returns the change still held when its timeout passes first: the command says it was not
    forgotten and why, and exits non-zero (the whole-branch review: it said "Forgotten" and exited 0)."""
    held = _Change(False)
    held.then = held          # the wait ran out: the same held change comes back
    out = io.StringIO()
    assert command.forget_agent("my-bot", out, bb=_Owner(held)) == 1 and held.waited
    assert "Forgotten" not in out.getvalue()
    assert "Not forgotten" in out.getvalue() and "stays bound" in out.getvalue()
