"""The Python client compares a proof and a token as bytes: a value outside ASCII is refused, never a TypeError.

``hmac.compare_digest`` raises ``TypeError`` when a ``str`` holds a character outside ASCII. The client's
``proof.verify`` compared the engine's proof that way, so a listener answering a non-ASCII proof made ``connect()``
raise a TypeError instead of ``EngineIdentityUnproven``; the Python test engine compared the caller's token header
the same way and answered a 500. The plugin's side compares through ``kernel.secret_compare``; the client may not
import the plugin, so it has its own ``proof.same``. (The TypeScript client already compares UTF-8 bytes.)

Contracts:
* ``proof.verify`` answers False for a proof outside ASCII, and still True for the right one;
* ``proof.same`` compares two strings as UTF-8 bytes in constant time, a lone surrogate included (a proof holding one
  is refused, never a UnicodeEncodeError);
* the Python test engine answers a token header outside ASCII as it answers any wrong token, never a 500.
"""

from __future__ import annotations

import http.client
import sys
from pathlib import Path

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

from blackbox import proof
from blackbox.testing import FakeEngine

KEY, NONCE, PORT, INSTANCE = "k" * 64, "n-1", 9712, "i-1"
NOT_ASCII = "é" * 64


def test_a_proof_outside_ascii_is_refused_not_raised():
    assert proof.verify(KEY, NONCE, PORT, INSTANCE, NOT_ASCII) is False
    assert proof.verify(KEY, NONCE, PORT, INSTANCE, proof.sign(KEY, NONCE, PORT, INSTANCE)) is True


def test_a_proof_holding_a_lone_surrogate_is_refused_not_raised():
    """JSON can carry a lone surrogate ("\\ud800") that UTF-8 can not encode: a program answering one must make verify()
    answer False (so connect() raises EngineIdentityUnproven), never a UnicodeEncodeError (the kernel's same_secret
    encodes with "surrogatepass" for the same reason)."""
    assert proof.verify(KEY, NONCE, PORT, INSTANCE, "\ud800") is False
    assert proof.same("\ud800", "\ud800") and not proof.same("\ud800", "\ud801")


def test_same_compares_strings_as_bytes():
    assert proof.same("abc", "abc") and not proof.same("abc", "abd")
    assert not proof.same(NOT_ASCII, "e" * 64) and proof.same(NOT_ASCII, NOT_ASCII)


def _status_with_token(engine: FakeEngine, token: bytes) -> int:
    connection = http.client.HTTPConnection("127.0.0.1", engine.port, timeout=10)
    connection.putrequest("GET", "/api/v1/settings")
    connection.putheader("X-Blackbox-Token", token)
    connection.endheaders()
    status = connection.getresponse().status
    connection.close()
    return status


def test_the_test_engine_answers_a_token_outside_ascii_as_any_wrong_token():
    with FakeEngine() as engine:
        wrong = _status_with_token(engine, b"x" * 64)
        assert wrong in (401, 403)   # a wrong credential, as the engine refuses one
        assert _status_with_token(engine, NOT_ASCII.encode("latin-1")) == wrong
