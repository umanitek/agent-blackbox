"""The held changes' namespace of a client (``bb.approvals``): what waits for the person, and ``blackbox approve``'s
two steps — split out of ``namespaces`` by the size alarm.

Usage::

    for held in bb.approvals.list():         # each change waiting for the person
        print(held.id, held.summary)
    step = bb.approvals.challenge(held.id)      # blackbox approve: root writes step.nonce into step.folder
    bb.approvals.confirm(held.id)               # approved only once root wrote it
    bb.approvals.answer(held.id, approve=True, proof=proof)   # the paired companion app's signed answer
    bb.approvals.pairing()                      # Pairing: paired, confirm_here, confirm_in_terminal
    change = bb.approvals.pair(key_hex, proof=proof)   # Change[Pairing]: paired, or held for the person

Every call is the owner's.
"""

from __future__ import annotations

from .. import models
from ..namespaces import Page, _Namespace, _op
from ..pages import Change
from .arguments import switch


class Approvals(_Namespace):
    """Changes waiting for the person: what each holds, and the two ways they are confirmed (the paired companion
    app's signed answer, or ``blackbox approve``'s terminal steps)."""

    def list(self) -> Page[models.Approval]:
        return self._list(_op("approvals.waiting"), models.Approval)

    def get(self, approval_id: str) -> models.Approval:
        return self._get(_op("approvals.get", approval_id), models.Approval)

    def challenge(self, approval_id: str) -> models.ApprovalChallenge:
        """``blackbox approve``'s first step: a one-time challenge root proves from the person's own terminal."""
        return models.ApprovalChallenge.from_json(
            self._send(_op("approvals.challenge", approval_id), body={}).body)

    def confirm(self, approval_id: str) -> models.Approval:
        """Its second step: approved only when root wrote the challenge (refused: :class:`errors.ApprovalDenied`)."""
        return models.Approval.from_json(
            self._send(_op("approvals.confirm", approval_id), body={}).body)

    def answer(self, approval_id: str, *, approve: bool, proof: str) -> models.Approval:
        """A companion app's answer: *proof* is the hex HMAC-SHA256, with its paired key, of
        ``<approve|deny>:<id>:<route>:<body_sha256>`` (the held change's own fields). Answered only from the companion
        app the person paired: any other program, or a proof that does not fit, is refused
        (:class:`errors.NotAuthorized`)."""
        body = {"approve": switch("approve", approve), "proof": str(proof)}
        return models.Approval.from_json(
            self._send(_op("approvals.answer", approval_id), body=body).body)

    def pairing(self) -> models.Pairing:
        """Whether a companion app's key is paired, and where the person can confirm a held change."""
        return self._get(_op("approvals.pairing"), models.Pairing)

    def pair(self, key: str, *, proof: str = "") -> Change[models.Pairing]:
        """Pair a companion app's *key* (64 hex characters). With *proof*, the hex HMAC-SHA256 of ``pair:<key>`` made
        with the key in force, it pairs at once; a first or fresh key is held for the person (``Change.approval``).
        Paired only from the companion app the person paired: any other program, or a proof that does not fit, is
        refused (:class:`errors.NotAuthorized`)."""
        return self._change(_op("approvals.pair"), {"key": str(key), "proof": str(proof)}, models.Pairing)


__all__ = ["Approvals"]
