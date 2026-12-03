"""A wrong sudo password at `blackbox approve` does not lock the person out of their own change
(FIX-0608, KI-709).

macOS round R9: three wrong passwords at sudo's prompt gave "Not confirmed" (right), but running
`blackbox approve` again with the right password answered "nothing to confirm (unknown, expired or
already asked)" until the request expired, up to 5 minutes: the request's one prompt was spent.
A retry at the person's terminal now gets a fresh challenge (root still has to write it); the one
prompt rule stays for the system's password dialog.
"""

from __future__ import annotations

from plugins.blackbox import approvals


def _held(store: approvals.Approvals) -> str:
    return store.hold("/api/settings", b'{"mode": "audit"}', ["Switch Blackbox to Audit mode"]).id


def test_a_retry_after_a_wrong_password_gets_a_new_challenge_and_can_approve():
    store = approvals.Approvals()
    request = _held(store)
    first = store.challenge(request)
    assert first                                                      # sudo then failed: nothing written
    second = store.challenge(request)
    assert second and second != first
    assert store.confirm_from_terminal(request, lambda rid, nonce: nonce == second)
    assert store.state(request) == "approved"


def test_a_retry_after_a_refused_proof_still_works():
    store = approvals.Approvals()
    request = _held(store)
    store.challenge(request)
    assert not store.confirm_from_terminal(request, lambda rid, nonce: False)   # wrong proof
    again = store.challenge(request)
    assert again and store.confirm_from_terminal(request, lambda rid, nonce: nonce == again)


def test_the_system_dialog_still_raises_once_and_an_approved_or_unknown_request_gets_no_challenge():
    store = approvals.Approvals()
    request = _held(store)
    assert store.mark_prompted(request) and not store.mark_prompted(request)
    assert store.challenge(request) is None                          # its one prompt was the system dialog
    other = store.hold("/api/settings", b'{"mode": "off"}', ["Switch Blackbox off"]).id
    nonce = store.challenge(other)
    assert store.confirm_from_terminal(other, lambda rid, n: n == nonce)
    assert store.challenge(other) is None and store.challenge("no-such-request") is None
