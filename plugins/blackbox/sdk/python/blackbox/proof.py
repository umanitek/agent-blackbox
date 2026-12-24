"""The engine's proof that it is the engine the record names, and the credential the client sends after it.

Usage::

    nonce = new_nonce()
    # on ONE connection: GET /api/v1/health?nonce=<nonce>  ->  {"proof": ...}
    if verify(key, nonce, record.port, record.instance_id, answer["proof"]):
        # the same connection may now carry bearer(key) in X-Blackbox-Token
        ...

Two keys are derived from the owner key, and the raw key never leaves the program (the security review):

* the PROOF key, ``HMAC(key, "blackbox-proof-key/v1")``: the engine signs ``blackbox-engine-proof/v1 \\n nonce
  \\n port \\n instance_id`` with it. Only a holder of the key can sign a fresh nonce, so a program that took
  the port can not; the port it signs is the one it is bound to, so one relaying to the real engine on
  another port gets a proof for the wrong port (design §3.3);
* the BEARER, ``HMAC(key, "blackbox-bearer/v1")``: what a request carries once its connection is proven.
  A listener that never proved itself never sees it (J13: every connection is proven before it is sent).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

CONTEXT = "blackbox-engine-proof/v1"
PROOF_KEY_CONTEXT, BEARER_CONTEXT = "blackbox-proof-key/v1", "blackbox-bearer/v1"


def _derive(key: str, context: str) -> str:
    return hmac.new(key.encode("utf-8"), context.encode("utf-8"), hashlib.sha256).hexdigest()


def bearer(key: str) -> str:
    """The credential a proven connection carries (never the raw key)."""
    return _derive(key, BEARER_CONTEXT)


def new_nonce() -> str:
    """A fresh challenge (never reused)."""
    return secrets.token_urlsafe(24)


def sign(key: str, nonce: str, port: int, instance_id: str) -> str:
    """The proof for *nonce* — the engine's side; the client only checks it."""
    text = "\n".join((CONTEXT, nonce, str(int(port)), instance_id))
    return hmac.new(_derive(key, PROOF_KEY_CONTEXT).encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


def same(expected: str, given: str) -> bool:
    """Whether two secrets are equal, compared as UTF-8 bytes in constant time. WHY bytes: ``hmac.compare_digest``
    raises ``TypeError`` on a str outside ASCII, so a value the other side chose would raise where it must be refused;
    WHY "surrogatepass": JSON can carry a lone surrogate (``"\\ud800"``), which plain UTF-8 refuses to encode (as the
    plugin's ``kernel.secret_compare`` does)."""
    return hmac.compare_digest(expected.encode("utf-8", "surrogatepass"), given.encode("utf-8", "surrogatepass"))


def verify(key: str, nonce: str, port: int, instance_id: str, proof: object) -> bool:
    """True when *proof* is the engine's signature of *nonce* for *port* and *instance_id*."""
    return isinstance(proof, str) and same(sign(key, nonce, port, instance_id), proof)


__all__ = ["BEARER_CONTEXT", "CONTEXT", "PROOF_KEY_CONTEXT", "bearer", "new_nonce", "same", "sign", "verify"]
