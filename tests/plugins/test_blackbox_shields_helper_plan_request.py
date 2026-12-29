"""The root helper's signed plan request (engine SDK design §14.2.5, DECIDED): a plan read on the v1 helper routes
must carry ``X-Blackbox-Helper-Signature`` = hex(HMAC-SHA256(key, "blackbox-helper-plan-request-v1\\n" + method + "\\n"
+ path + "\\n" + ts + "\\n" + nonce)), a time within ``REPORT_FRESH_SECONDS`` of now and a single-use nonce equal to
the plan's ``nonce`` parameter — so an agent on this machine can not read the firewall plan.

Contracts:
- the shared test vector is the one the helper crate asserts (helper/src/link.rs), byte for byte;
- a request signed with the key, fresh, new and for the plan's own nonce passes; a wrong or missing signature, an
  old or future time, a replayed nonce, a nonce that differs from the plan's, another method or path, and every
  request while this machine has no usable key are refused 401;
- the nonce is single-use through the reports' own seen-nonce store: a nonce a report used can not sign a plan
  read, and the other way round.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields import helper_link
from plugins.blackbox.shields.shield_api import ShieldApiError

#: The vector both sides assert (helper/src/link.rs): key 0x07 * 32, GET, the network plan path, ts, nonce.
KEY = bytes([7]) * 32
VECTOR_PATH = "/api/v1/helper/plans/network"
VECTOR_NONCE = "00112233445566778899aabbccddeeff"  # gitleaks:allow (a made-up test nonce, not a secret)
VECTOR = "9a739fd2716d989234f6e7d618168b59b2052b74eb389426480c20c384d34fa7"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    return tmp_path


def _pair() -> None:
    path = helper_link.key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(KEY)


def _headers(nonce: str, stamp: int, path: str = VECTOR_PATH, method: str = "GET", key: bytes = KEY) -> dict:
    return {helper_link.HELPER_SIGNATURE_HEADER: helper_link.sign_plan_request(key, method, path, stamp, nonce),
            helper_link.HELPER_TIMESTAMP_HEADER: str(stamp), helper_link.HELPER_NONCE_HEADER: nonce}


def _require(headers: dict, nonce_param: str, path: str = VECTOR_PATH) -> None:
    helper_link.require_signed_plan_request(headers, "GET", path, {"nonce": nonce_param})


def test_the_shared_plan_request_vector_matches_the_helper_crate():
    assert helper_link.PLAN_REQUEST_SIGNING_CONTEXT == b"blackbox-helper-plan-request-v1\n"
    assert helper_link.sign_plan_request(KEY, "GET", VECTOR_PATH, 1_700_000_000, VECTOR_NONCE) == VECTOR


def test_a_fresh_new_request_signed_for_the_plans_nonce_passes(home):
    _pair()
    nonce, now = "1a" * 16, int(time.time())
    _require(_headers(nonce, now), nonce)


def _without(headers: dict, name: str) -> dict:
    return {key: value for key, value in headers.items() if key != name}


#: Each way a request is not the helper's own: (nonce, now) -> (the request's headers, the plan's nonce parameter).
_NOT_THE_HELPERS = {
    "unsigned": lambda nonce, now: (_without(_headers(nonce, now), helper_link.HELPER_SIGNATURE_HEADER), nonce),
    "wrong-key": lambda nonce, now: (_headers(nonce, now, key=bytes(32)), nonce),
    "old": lambda nonce, now: (_headers(nonce, now - helper_link.REPORT_FRESH_SECONDS - 5), nonce),
    "future": lambda nonce, now: (_headers(nonce, now + helper_link.REPORT_FRESH_SECONDS + 5), nonce),
    # the plan would be signed for another nonce than the request proved
    "nonce-mismatch": lambda nonce, now: (_headers(nonce, now), "4d" * 16),
    "other-path": lambda nonce, now: (_headers(nonce, now, path="/api/v1/helper/plans/files"), nonce),
    "other-method": lambda nonce, now: (_headers(nonce, now, method="POST"), nonce),
    "malformed-nonce": lambda _nonce, now: (_headers("NOT-HEX", now), "NOT-HEX"),
    "no-time": lambda nonce, now: (_without(_headers(nonce, now), helper_link.HELPER_TIMESTAMP_HEADER), nonce),
}


@pytest.mark.parametrize("why", sorted(_NOT_THE_HELPERS))
def test_a_request_that_is_not_the_helpers_own_is_refused(home, why):
    _pair()
    nonce = f"{sorted(_NOT_THE_HELPERS).index(why) + 1:02x}" * 16   # a fresh nonce per case (one process-wide store)
    headers, param = _NOT_THE_HELPERS[why](nonce, int(time.time()))
    with pytest.raises(ShieldApiError) as refused:
        _require(headers, param)
    assert refused.value.status == 401 and "plan request" in refused.value.message


def test_a_replayed_request_is_refused(home):
    _pair()
    nonce, now = "5a" * 16, int(time.time())
    _require(_headers(nonce, now), nonce)
    with pytest.raises(ShieldApiError) as again:
        _require(_headers(nonce, now), nonce)
    assert again.value.status == 401


def test_the_nonce_is_single_use_across_reports_and_plan_requests(home):
    """ONE seen-nonce store and window for both (§14.2.5): a nonce one used can never sign the other."""
    from plugins.blackbox.shields.shield_api import ShieldContext

    _pair()
    now, body = int(time.time()), b'{"running":true}'
    used_by_report = "6a" * 16
    report = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda _m: None, request_body=body,
                           request_headers={helper_link.HELPER_SIGNATURE_HEADER.lower(): helper_link.sign_report(KEY, now, used_by_report, body),
                                            helper_link.HELPER_TIMESTAMP_HEADER.lower(): str(now),
                                            helper_link.HELPER_NONCE_HEADER.lower(): used_by_report})
    helper_link.require_signed_report(report)
    with pytest.raises(ShieldApiError):
        _require(_headers(used_by_report, now), used_by_report)
    used_by_plan = "6b" * 16
    _require(_headers(used_by_plan, now), used_by_plan)
    replayed = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda _m: None, request_body=body,
                             request_headers={helper_link.HELPER_SIGNATURE_HEADER.lower(): helper_link.sign_report(KEY, now, used_by_plan, body),
                                              helper_link.HELPER_TIMESTAMP_HEADER.lower(): str(now),
                                              helper_link.HELPER_NONCE_HEADER.lower(): used_by_plan})
    with pytest.raises(ShieldApiError):
        helper_link.require_signed_report(replayed)


def test_with_no_usable_key_every_plan_request_is_refused(home):
    nonce, now = "7a" * 16, int(time.time())
    with pytest.raises(ShieldApiError) as not_paired:
        _require(_headers(nonce, now), nonce)
    assert not_paired.value.status == 401 and "reinstall" in not_paired.value.message
    path = helper_link.key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"short")
    with pytest.raises(ShieldApiError) as broken:
        _require(_headers("7b" * 16, now), "7b" * 16)
    assert broken.value.status == 401 and "broken" in broken.value.message
