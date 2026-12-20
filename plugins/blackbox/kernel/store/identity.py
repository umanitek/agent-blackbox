"""Where the node keeps its graph store, and which node a reading was taken on.

* :data:`STORE_FOLDER` — the folder under the node's home that holds its Oxigraph store.
* :func:`node_identity` — a short id of the node set up in a home: a hash of its ``auth.token``,
  which the node writes at random when it is set up from nothing. A reinstall that wiped the
  node gives a new one; the token itself never leaves this function.
* :func:`node_proof` — the answer to a challenge: an HMAC of a caller's nonce keyed on the token,
  so the read front can show it runs with this node's token without ever showing the token, and an
  answer read off the front once proves nothing for the next nonce.

Usage::

    node = node_identity(cfg.dkg_home)      # "" when no node is set up there
    proof = node_proof(cfg.dkg_home, nonce)  # "" when this user cannot read the token
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from ..bounded_files import read_small_text

#: The folder the node keeps its graph store in (``$DKG_HOME/oxigraph-data``).
STORE_FOLDER = "oxigraph-data"
#: The node's own credential file, written when the node is first set up.
TOKEN_FILE = "auth.token"
#: What the challenge HMAC is about: keeps the token's use here apart from any other use of it.
_PROOF_CONTEXT = b"blackbox-store-read-front/1:"
#: A token is a short line; anything longer is not one.
_TOKEN_MAX_BYTES = 4096


def node_identity(dkg_home: str | Path) -> str:
    """A 16-hex id of the node in *dkg_home* ("" when it has no token: not set up, or unreadable).
    WHY the token and not the store folder: a deleted folder's inode is reused at once on Linux,
    so a wiped store would look the same; a store wiped on the same node is told by its count
    instead (``ruleset.live.first_load``)."""
    token = (read_small_text(str(Path(dkg_home) / TOKEN_FILE), _TOKEN_MAX_BYTES) or "").strip()
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16] if token else ""


def node_proof(dkg_home: str | Path, nonce: str) -> str:
    """The hex HMAC-SHA256 of *nonce* keyed on the token of the node in *dkg_home* ("" when this
    user cannot read a token there)."""
    token = (read_small_text(str(Path(dkg_home) / TOKEN_FILE), _TOKEN_MAX_BYTES) or "").strip()
    if not token:
        return ""
    return hmac.new(token.encode("utf-8"), _PROOF_CONTEXT + nonce.encode("ascii", "replace"), hashlib.sha256).hexdigest()


__all__ = ["STORE_FOLDER", "TOKEN_FILE", "node_identity", "node_proof"]
