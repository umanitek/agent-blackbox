"""A signature check given text that is not ASCII refuses it (401), never fails with a 500 (review FOLLOW).

``hmac.compare_digest`` raises ``TypeError`` when a ``str`` holds a character outside ASCII. The plan read's
query nonce was compared as it came, and the signature headers of a plan request and of a report too, so
such a value answered 500 instead of the 401 every other wrong request gets. Every comparison now reads
bytes.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields import helper_link
from plugins.blackbox.shields.shield_api import ShieldApiError, ShieldContext

KEY = bytes([7]) * 32
PLAN_PATH = "/api/v1/helper/plans/network"
NOT_ASCII = "é" * 32


@pytest.fixture
def paired(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    path = helper_link.key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(KEY)


def _plan_headers(nonce: str, stamp: int, signature: str = "") -> dict:
    return {helper_link.HELPER_SIGNATURE_HEADER: signature or helper_link.sign_plan_request(KEY, "GET", PLAN_PATH, stamp, nonce),
            helper_link.HELPER_TIMESTAMP_HEADER: str(stamp), helper_link.HELPER_NONCE_HEADER: nonce}


def _refused(call) -> int:
    with pytest.raises(ShieldApiError) as refusal:
        call()
    return refusal.value.status


def test_a_plan_reads_query_nonce_out_of_ascii_is_a_401(paired):
    now = int(time.time())
    headers = _plan_headers("1a" * 16, now)
    assert _refused(lambda: helper_link.require_signed_plan_request(headers, "GET", PLAN_PATH, {"nonce": NOT_ASCII})) == 401


def test_a_plan_requests_signature_out_of_ascii_is_a_401(paired):
    now = int(time.time())
    headers = _plan_headers("2b" * 16, now, signature="é" * 64)
    assert _refused(lambda: helper_link.require_signed_plan_request(headers, "GET", PLAN_PATH, {"nonce": "2b" * 16})) == 401


@pytest.mark.parametrize("v2", [True, False], ids=["signed-report", "legacy-report"])
def test_a_reports_signature_out_of_ascii_is_a_401(paired, v2):
    headers = {helper_link.HELPER_SIGNATURE_HEADER: "é" * 64}
    if v2:
        headers |= {helper_link.HELPER_TIMESTAMP_HEADER: str(int(time.time())), helper_link.HELPER_NONCE_HEADER: "3c" * 16}
    context = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda _m: None, request_body=b'{"running":true}',
                            request_headers={name.lower(): value for name, value in headers.items()})
    assert _refused(lambda: helper_link.require_signed_report(context)) == 401
