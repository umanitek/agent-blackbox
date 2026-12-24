"""A stand-in for the engine SDK's ``approvals`` namespace (``bb.approvals``), for ``blackbox approve``'s tests: the
held changes it lists, the challenge it answers (or the refusal it raises) and what confirm says. Records and errors are
the bundled SDK's own (``kernel.bundled_sdk``)."""

from __future__ import annotations

from _blackbox_loader import load_blackbox

sdk = load_blackbox("kernel.bundled_sdk").client()


class FakeApprovals:
    def __init__(self, waiting, *, nonce="n0nce", refuse_challenge="", confirmed=True):
        self.held = [sdk.models.Approval(id=ident, reasons=tuple(reasons)) for ident, reasons in waiting]
        self.nonce, self.refuse_challenge, self.confirmed, self.asked = nonce, refuse_challenge, confirmed, []

    def get(self, ident):
        approved = ("confirm", ident) in self.asked and self.confirmed
        return sdk.models.Approval(id=ident, state="approved" if approved else "waiting")

    def waiting(self):
        return sdk.Page(tuple(self.held), None)

    def challenge(self, ident):
        self.asked.append(("challenge", ident))
        if self.refuse_challenge:
            raise sdk.errors.BlackboxError(self.refuse_challenge, code="approval_expired")
        return sdk.models.ApprovalChallenge(nonce=self.nonce, folder="/somewhere/else")

    def confirm(self, ident):
        self.asked.append(("confirm", ident))
        if not self.confirmed:
            raise sdk.errors.ApprovalDenied("not confirmed: protection stays on", code="approval_denied")
        return sdk.models.Approval(id=ident, state="approved")


class FakeChange:
    """A stand-in ``Change``: applied with *value*, or held until :meth:`wait` (then applied with *value*)."""

    def __init__(self, applied, value=None, approval_id="abc123"):
        self.applied, self.value, self.waited = applied, value, False
        self.approval = None if applied else sdk.models.Approval(id=approval_id)

    def wait(self, timeout):
        self.waited = True
        return FakeChange(True, self.value)


class FakeOwner:
    """A stand-in owner client: its ``protection.set`` / ``threats.accept_listing`` answer the given change (or raise
    *refusal*), and its ``approvals`` is a :class:`FakeApprovals`."""

    def __init__(self, change=None, refusal=None, approvals=None):
        self.change, self.refusal, self.sent = change, refusal, []
        self.approvals = approvals or FakeApprovals([])
        self.protection = self.threats = self
        self.running, self.scope = True, "owner"

    def _answer(self, what):
        self.sent.append(what)
        if self.refusal:
            raise self.refusal
        return self.change

    def set(self, *, stopped):
        return self._answer(("stopped", stopped))

    def accept_listing(self):
        return self._answer("accept-listing")
