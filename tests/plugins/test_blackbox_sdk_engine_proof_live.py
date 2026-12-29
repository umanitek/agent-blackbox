"""The engine proof end to end against the REAL engine process (docs/sdk/native-clients.md), not a fake.

The vectors (``test_blackbox_sdk_engine_proof_vectors.py``) show every implementation computes the same values. This
shows the running engine answers the way the page says, so a native client that follows the page connects:

* a client written from the page alone (``http.client``, ``hmac``, ``hashlib``; no SDK) reads ``engine.json`` and
  the owner key, proves the engine on one connection, and on that connection reads an owner route with the bearer;
* the proof the engine signed does not verify for another port or another instance: a relay or a stale record is
  caught before anything secret is sent;
* the engine refuses an owner route without the bearer, or with a wrong one;
* the Python and the TypeScript clients connect to the same engine and read the same route.

Marked ``integration`` (excluded by default) and run on the test VM only (LES-120: it starts Blackbox's own app):
``misc/bb-tests/run.sh <rev> tests/plugins/test_blackbox_sdk_engine_proof_live.py -- -m integration``.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

import pytest
from _real_engine import real_engine

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

import blackbox

pytestmark = pytest.mark.integration
OWNER_ROUTE = "/api/v1/settings"
TS_CLIENT = (SDK / "typescript" / "dist" / "index.js").as_uri()


@pytest.fixture(scope="module")
def home(tmp_path_factory, request):
    with real_engine(tmp_path_factory.mktemp("engine"), request) as engine_home:
        yield engine_home


def _hex_hmac(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _owner_key(home: Path) -> str:
    """The page's step 1: a regular file of ours, no group or other bits, not a link, checked and read on one open."""
    descriptor = os.open(home / "dashboard-change.key", os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        assert stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_uid == os.getuid()
        return os.read(descriptor, 4096).decode("utf-8-sig").strip()
    finally:
        os.close(descriptor)


def _expected_proof(owner: str, nonce: str, port: int, instance_id: str) -> str:
    """The page's step 2.4."""
    proof_key = _hex_hmac(owner.encode("utf-8"), "blackbox-proof-key/v1")
    return _hex_hmac(proof_key.encode("utf-8"), "\n".join(("blackbox-engine-proof/v1", nonce, str(port), instance_id)))


def _ask(connection: http.client.HTTPConnection, path: str, headers=None) -> tuple[int, object]:
    connection.request("GET", path, headers={"Accept": "application/json", **(headers or {})})
    response = connection.getresponse()
    body = response.read()
    return response.status, json.loads(body) if body else None


def _proven(home: Path) -> tuple[http.client.HTTPConnection, str, dict, str]:
    """The page's steps 1 and 2 on one new connection: (that connection, the owner key, the record, the proof)."""
    record = json.loads((home / "engine.json").read_text(encoding="utf-8"))
    owner = _owner_key(home)
    connection = http.client.HTTPConnection("127.0.0.1", int(record["port"]), timeout=10)
    nonce = secrets.token_urlsafe(24)
    status, body = _ask(connection, "/api/v1/health?" + urlencode({"nonce": nonce}))
    assert status == 200 and isinstance(body, dict)
    signed = str(body.get("proof") or "")
    assert hmac.compare_digest(signed, _expected_proof(owner, nonce, int(record["port"]), record["instance_id"]))
    return connection, owner, record, nonce + "\0" + signed


def test_a_client_written_from_the_page_proves_the_engine_and_reads_an_owner_route(home):
    connection, owner, _record, _ = _proven(home)
    try:
        status, body = _ask(connection, OWNER_ROUTE, {"X-Blackbox-Token": _hex_hmac(owner.encode("utf-8"),
                                                                                    "blackbox-bearer/v1")})
        assert status == 200 and isinstance(body, dict) and body.get("mode")
    finally:
        connection.close()


def test_the_engines_proof_does_not_verify_for_another_port_or_instance(home):
    connection, owner, record, signed_for = _proven(home)
    connection.close()
    nonce, signed = signed_for.split("\0")
    port, instance_id = int(record["port"]), record["instance_id"]
    assert signed != _expected_proof(owner, nonce, port + 1, instance_id)
    assert signed != _expected_proof(owner, nonce, port, instance_id + "0")


@pytest.mark.parametrize("token", ["", "0" * 64])
def test_the_engine_refuses_an_owner_route_without_the_bearer_or_with_a_wrong_one(home, token):
    connection, _owner, _record, _ = _proven(home)
    try:
        status, _body = _ask(connection, OWNER_ROUTE, {"X-Blackbox-Token": token} if token else {})
        assert status in (401, 403), status
    finally:
        connection.close()


def test_the_python_client_connects_to_the_same_engine(home):
    settings = blackbox.connect(home=home, environ={}).settings.get()
    assert settings.mode


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_connects_to_the_same_engine(home):
    script = f"""
      const {{ connect }} = await import({json.dumps(TS_CLIENT)});
      const bb = await connect({{ home: {json.dumps(str(home))}, env: {{}} }});
      console.log(JSON.stringify({{ mode: (await bb.settings.get()).mode }}));
    """
    done = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1])["mode"]
