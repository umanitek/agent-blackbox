"""The engine proof's published test vectors hold for every implementation (docs/sdk/native-clients.md).

A native client (a companion app's native side, a client in another language) proves the engine exactly as the two
SDK clients do, and it checks its code against ``docs/sdk/conformance/engine-proof-vectors.json``. That file is only
worth something if every implementation reproduces it, so each one is held to it here:

* the page's own steps, written from its text with nothing but ``hmac`` and ``hashlib``;
* the Python client (``blackbox.proof``) and the TypeScript client (``dist/proof.js``, through node);
* Blackbox itself: the engine's signer and bearer (``engine.proof``) and the companion app's two signatures as the
  approvals store checks them (``approvals.sign``, ``pair_message``, ``answer_message``).

A proof made for another port, another instance or another nonce never verifies. The end-to-end run against the real
engine process is ``test_blackbox_sdk_engine_proof_live.py``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import proof

VECTORS = json.loads((REPO / "plugins/blackbox/docs/sdk/conformance/engine-proof-vectors.json").read_text(encoding="utf-8"))
TS_PROOF = (SDK / "typescript" / "dist" / "proof.js").as_uri()


def _hex_hmac(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def test_the_pages_own_steps_reproduce_every_vector():
    """Written from the page, not from the clients: the vectors say what the page says."""
    owner = VECTORS["owner"]
    proof_key = _hex_hmac(owner.encode("utf-8"), "blackbox-proof-key/v1")
    assert proof_key == VECTORS["proof_hmac_of_owner"]
    assert _hex_hmac(owner.encode("utf-8"), "blackbox-bearer/v1") == VECTORS["bearer"]
    for case in VECTORS["proofs"]:
        message = "\n".join(("blackbox-engine-proof/v1", case["nonce"], str(case["port"]), case["instance_id"]))
        assert message == case["message"]
        assert _hex_hmac(proof_key.encode("utf-8"), message) == case["proof"]
    pairing = VECTORS["pairing"]
    assert pairing["message"] == f"pair:{pairing['new_hex']}"
    assert _hex_hmac(bytes.fromhex(pairing["current_hex"]), pairing["message"]) == pairing["proof"]
    for answer in VECTORS["answers"]:
        assert answer["message"] == f"{answer['verb']}:{answer['id']}:{answer['route']}:{answer['body_sha256']}"
        assert _hex_hmac(bytes.fromhex(answer["paired_hex"]), answer["message"]) == answer["proof"]


def test_the_python_client_reproduces_every_vector_and_refuses_a_proof_for_anything_else():
    owner = VECTORS["owner"]
    assert proof.bearer(owner) == VECTORS["bearer"]
    for case in VECTORS["proofs"]:
        assert proof.sign(owner, case["nonce"], case["port"], case["instance_id"]) == case["proof"]
        assert proof.verify(owner, case["nonce"], case["port"], case["instance_id"], case["proof"])
        assert not proof.verify(owner, case["nonce"], case["port"] + 1, case["instance_id"], case["proof"])
        assert not proof.verify(owner, case["nonce"], case["port"], case["instance_id"] + "0", case["proof"])
        assert not proof.verify(owner, case["nonce"] + "0", case["port"], case["instance_id"], case["proof"])
        assert not proof.verify(owner + "0", case["nonce"], case["port"], case["instance_id"], case["proof"])


def test_the_engine_signs_and_checks_what_the_vectors_say():
    engine_proof = load_blackbox("engine.proof")
    owner = VECTORS["owner"]
    assert engine_proof.bearer_token(owner) == VECTORS["bearer"]
    for case in VECTORS["proofs"]:
        assert engine_proof.sign_proof(owner, case["nonce"], case["port"], case["instance_id"]) == case["proof"]


def test_the_approvals_store_checks_the_companion_apps_signatures_as_the_vectors_say():
    approvals = load_blackbox("approvals")
    pairing = VECTORS["pairing"]
    assert approvals.pair_message(pairing["new_hex"]) == pairing["message"]
    assert approvals.sign(bytes.fromhex(pairing["current_hex"]), pairing["message"]) == pairing["proof"]
    for answer in VECTORS["answers"]:
        held = types.SimpleNamespace(id=answer["id"], route=answer["route"], body_sha256=answer["body_sha256"])
        assert approvals.answer_message(answer["verb"], held) == answer["message"]
        assert approvals.sign(bytes.fromhex(answer["paired_hex"]), answer["message"]) == answer["proof"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_reproduces_every_vector_and_refuses_a_proof_for_anything_else():
    script = f"""
      const {{ bearer, sign, verify }} = await import({json.dumps(TS_PROOF)});
      const vectors = {json.dumps(VECTORS)};
      const owner = vectors.owner;
      const out = {{ bearer: bearer(owner), proofs: [] }};
      for (const c of vectors.proofs) {{
        out.proofs.push({{ proof: sign(owner, c.nonce, c.port, c.instance_id),
                           ok: verify(owner, c.nonce, c.port, c.instance_id, c.proof),
                           otherPort: verify(owner, c.nonce, c.port + 1, c.instance_id, c.proof),
                           otherInstance: verify(owner, c.nonce, c.port, c.instance_id + "0", c.proof),
                           otherNonce: verify(owner, c.nonce + "0", c.port, c.instance_id, c.proof) }});
      }}
      console.log(JSON.stringify(out));
    """
    done = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["bearer"] == VECTORS["bearer"]
    for case, got in zip(VECTORS["proofs"], seen["proofs"], strict=True):
        assert got == {"proof": case["proof"], "ok": True, "otherPort": False, "otherInstance": False,
                       "otherNonce": False}
