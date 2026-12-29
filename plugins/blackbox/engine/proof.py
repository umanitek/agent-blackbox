"""The engine's side of the connection proof and the credential (the client's ``blackbox/proof.py``).

Usage (the v1 health handler and the scope resolver, P4)::

    sign_proof(key, nonce, bound_port, instance_id)   # the hex HMAC the client checks; bound_port: the port the
                                                      # engine BOUND, never one taken from the request (J15)
    secrets.compare_digest(request_token, bearer_token(key))   # an owner request's credential
    secrets.compare_digest(request_token, viewer_token(key))   # the dashboard's read-only view's (DEC-332)

Three keys are derived from the owner key, one way each; the raw key never crosses the wire. The client can not
import the plugin, so the proof and the bearer are written twice; ``test_blackbox_engine`` proves the two sides
agree. The viewer key has no client side: only the read-only view's proxy presents it, read from its key file
(``kernel.session_token``), and it reads only the routes listed for the view, never the owner's.
"""

from __future__ import annotations

import hashlib
import hmac

CONTEXT = "blackbox-engine-proof/v1"
PROOF_KEY_CONTEXT, BEARER_CONTEXT, VIEWER_CONTEXT = "blackbox-proof-key/v1", "blackbox-bearer/v1", "blackbox-viewer/v1"


def _derive(key: str, context: str) -> str:
    return hmac.new(key.encode("utf-8"), context.encode("utf-8"), hashlib.sha256).hexdigest()


def bearer_token(key: str) -> str:
    """The credential an owner request carries (derived from the key, never the key)."""
    return _derive(key, BEARER_CONTEXT)


def viewer_token(key: str) -> str:
    """The credential the dashboard's read-only view presents (derived from the key, never the key, never the
    bearer): a read of the view's routes only (``engine.contract.VIEWER``)."""
    return _derive(key, VIEWER_CONTEXT)


def sign_proof(key: str, nonce: str, port: int, instance_id: str) -> str:
    """HMAC-SHA256 under the derived proof key of the context, *nonce*, *port* and *instance_id*."""
    text = "\n".join((CONTEXT, nonce, str(int(port)), instance_id))
    return hmac.new(_derive(key, PROOF_KEY_CONTEXT).encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


__all__ = ["BEARER_CONTEXT", "CONTEXT", "PROOF_KEY_CONTEXT", "VIEWER_CONTEXT", "bearer_token", "sign_proof", "viewer_token"]
