"""SSH access: freezing this machine and lifting a freeze (``shields/network/ssh_access``: freeze,
requests, frozen_mark, report_part, guard).

Contracts: while frozen every AI agent tool call is refused in Audit AND Block mode, with Network
Shield off — the moment the freeze is asked, before any helper confirms it; a freeze never
replaces one already held; a full freeze needs something that can lift it and is never lifted
"locally"; a release code is hashed the organisation's way (letters and digits kept, upper-cased,
``blackbox-release:`` prefix) and a wrong code or signature is refused and recorded; while the root
helper holds a freeze only the helper decides its release (this side forwards a one-shot request);
what a freeze does is answered part by part (agents paused; the network closed, not supported here, or not
confirmed), never one yes for both, and ``blackbox status`` says a freeze in force; a freeze the helper reports is read back, never in effect once its report is stale (LES-166); a
bad report part refuses the whole report.
"""

from __future__ import annotations

import dataclasses
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from _blackbox_loader import load_blackbox

shields = load_blackbox("shields")
extensions = load_blackbox("shields.extensions")
network_mode = load_blackbox("shields.network.mode")
ssh_access = load_blackbox("shields.network.ssh_access")
freezing = load_blackbox("shields.network.ssh_access.freezing")
requests = load_blackbox("shields.network.ssh_access.requests")
report_part = load_blackbox("shields.network.ssh_access.report_part")
events = load_blackbox("shields.network.ssh_access.events")
ShieldApiError = load_blackbox("shields.shield_api").ShieldApiError
guard = load_blackbox("guard")
hooks = load_blackbox("guard.hooks")
guard_background = load_blackbox("guard.background")
config_mod = load_blackbox("kernel.config")
ruleset_mod = load_blackbox("ruleset")

CODE = "K7QX-2M9P-WD4R-8TZH"
#: sha256(b"blackbox-release:K7QX2M9PWD4R8TZH"), as the organisation's server makes it.
CODE_HASH = "d9f8aa9eaaebb07433ccdaa9eb4ebda7896de24ca291c82826f1668c1088cd35"
RELEASE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
RELEASE_PUBLIC = RELEASE_KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setattr(network_mode, "stored_section", dict)
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=False))
    return tmp_path


def _sign(freeze_id: str) -> str:
    return RELEASE_KEY.sign(b"blackbox-release-v1:" + freeze_id.encode()).hex()


def _helper_report(freeze: dict, at: float) -> None:
    part = report_part.validate({"level": "flag", "control": {"applied": False}, "freeze": freeze}, at)
    report_part.record(part, at)


# ------------------------------------------------------------------ agents paused


@pytest.mark.parametrize("mode", ["audit", "block"])
def test_every_agent_call_is_refused_while_frozen_in_every_mode_with_the_shield_off(monkeypatch, mode):
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode=mode, report=False))
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    shields.reload_registry()
    assert guard.tool_call_verdict("read_file", {"path": "README.md"})["decision"] != "block"
    ssh_access.freeze("trusted", "organisation", "incident", organisation="Acme")
    verdict = guard.tool_call_verdict("read_file", {"path": "README.md"})
    assert verdict["decision"] == "block" and verdict["blocked"] == [ssh_access.FROZEN_ID]
    assert "manages this machine" in verdict["message"]
    ssh_access.unfreeze(by="local")
    assert guard.tool_call_verdict("read_file", {"path": "README.md"})["decision"] != "block"


def test_a_local_freeze_is_the_person_s_own_protection():
    ssh_access.freeze("trusted", "local", "away for lunch")
    [finding] = ssh_access.guard_findings("terminal")
    assert finding.matched == load_blackbox("detection").PERSON_PROTECTED


# ------------------------------------------------------------------ asking and lifting (no helper)


def test_a_freeze_is_never_replaced_by_another():
    first = ssh_access.freeze("trusted", "local", "one")
    again = ssh_access.freeze("full", "organisation", "two", release_code_hash=CODE_HASH)
    assert again.freeze_id == first.freeze_id and again.level == "trusted"
    assert first.frozen and not first.in_effect, "asked, not yet confirmed by a helper"


def test_a_full_freeze_needs_a_way_out_and_is_never_lifted_locally():
    with pytest.raises(ShieldApiError):
        ssh_access.freeze("full", "organisation", "no way out")
    ssh_access.freeze("full", "organisation", "incident", release_code_hash=CODE_HASH)
    with pytest.raises(ShieldApiError) as refused:
        ssh_access.unfreeze(by="local")
    assert refused.value.status == 403 and ssh_access.freeze_state().frozen


def test_the_release_code_is_hashed_the_organisation_s_way():
    assert freezing.release_code_hash(CODE) == CODE_HASH
    assert freezing.release_code_hash("k7qx 2m9p wd4r 8tzh") == CODE_HASH, "case, spaces and dashes do not matter"


def test_a_wrong_code_is_refused_and_recorded_and_the_right_one_lifts():
    ssh_access.freeze("full", "organisation", "incident", release_code_hash=CODE_HASH)
    with pytest.raises(ShieldApiError) as refused:
        ssh_access.unfreeze(by="code", release_code="WRONG-CODE")
    assert refused.value.status == 403
    assert [e["kind"] for e in events.recent()] == ["freeze_release_refused"]
    assert not ssh_access.unfreeze(by="code", release_code=CODE.lower()).frozen
    assert ssh_access.guard_findings("terminal") == []


def _release(freeze_id: str, machine: str = "m-1", expires_at: int = 0, key=None) -> dict:
    expires_at = expires_at or int(time.time()) + 600
    message = f"blackbox-release-v2:{machine}:{freeze_id}:cmd-1:{expires_at}".encode()
    return {"signature_hex": (key or RELEASE_KEY).sign(message).hex(), "command_id": "cmd-1", "expires_at": expires_at, "machine_id": "m-1"}


def test_only_the_release_key_s_signature_over_this_freeze_lifts_it():
    state = ssh_access.freeze("full", "organisation", "incident", release_public_key=RELEASE_PUBLIC)
    for refused in (_release(state.freeze_id, key=Ed25519PrivateKey.generate()), _release("0" * 32)):
        with pytest.raises(ShieldApiError):
            ssh_access.unfreeze(by="organisation", **refused)
    assert not ssh_access.unfreeze(by="organisation", **_release(state.freeze_id)).frozen


def test_a_release_for_another_machine_an_expired_one_or_the_retired_format_lifts_nothing():
    """Review round 3 (E3/D3): a release is bound to the machine, the command and an expiry."""
    state = ssh_access.freeze("full", "organisation", "incident", release_public_key=RELEASE_PUBLIC)
    v1 = {"signature_hex": _sign(state.freeze_id), "command_id": "cmd-1", "expires_at": int(time.time()) + 600, "machine_id": "m-1"}
    for refused in (v1, _release(state.freeze_id, machine="m-2"), _release(state.freeze_id, expires_at=int(time.time()) - 1)):
        with pytest.raises(ShieldApiError):
            ssh_access.unfreeze(by="organisation", **refused)
    assert ssh_access.freeze_state().frozen


# ------------------------------------------------------------------ with the root helper


def test_while_the_helper_holds_the_freeze_it_alone_decides_the_release():
    state = ssh_access.freeze("full", "organisation", "incident", release_code_hash=CODE_HASH, keep_reachable=("203.0.113.5",))
    plan = ssh_access.plan_part()
    assert plan["freeze"]["request"]["freeze_id"] == state.freeze_id
    assert plan["freeze"]["request"]["keep_reachable"] == ["203.0.113.5"]
    now = time.time()
    _helper_report({"frozen": True, "freeze_id": state.freeze_id, "level": "full", "by": "organisation",
                    "in_effect": True, "since": int(now)}, now)
    assert ssh_access.plan_part()["freeze"]["request"] is None, "taken: the code's hash now lives only in the helper"
    assert ssh_access.freeze_state().in_effect
    assert ssh_access.unfreeze(by="code", release_code=CODE).frozen, "still frozen until the helper confirms"
    request = ssh_access.plan_part()["freeze"]["unfreeze"]
    assert request["freeze_id"] == state.freeze_id and request["release_code"] == CODE
    _helper_report({"frozen": False, "freeze_id": state.freeze_id}, time.time())
    assert not ssh_access.freeze_state().frozen and ssh_access.guard_findings("x") == []


def test_an_organisation_s_order_and_release_reach_the_helper_beside_the_request():
    """E3: the helper checks the organisation's order and its v2 release; this side carries them."""
    order = {"command_id": "cmd-7", "order_expires_at": int(time.time()) + 600, "order_signature": "ab" * 64}
    state = ssh_access.freeze("full", "organisation", "incident", release_public_key=RELEASE_PUBLIC, auto_release_seconds=60, **order)
    request = ssh_access.plan_part()["freeze"]["request"]
    assert {key: request[key] for key in order} == order and request["auto_release_seconds"] == 60
    with pytest.raises(ShieldApiError):
        ssh_access.freeze("full", "organisation", "x", release_public_key=RELEASE_PUBLIC, command_id="cmd 7!", order_signature="ab" * 64)
    now = time.time()
    _helper_report({"frozen": True, "freeze_id": state.freeze_id, "level": "full", "by": "organisation", "in_effect": True, "since": int(now)}, now)
    release = _release(state.freeze_id)
    ssh_access.unfreeze(by="organisation", **release)
    asked = ssh_access.plan_part()["freeze"]["unfreeze"]
    assert {key: asked[key] for key in release} == release


def test_a_stale_helper_report_keeps_the_freeze_but_never_in_effect():
    long_ago = time.time() - 3600
    _helper_report({"frozen": True, "freeze_id": "ab" * 16, "level": "trusted", "by": "auto", "trigger": "unapproved_key",
                    "in_effect": True, "since": int(long_ago)}, long_ago)
    state = ssh_access.freeze_state()
    assert state.frozen and state.trigger == "unapproved_key" and not state.in_effect


def test_an_automatic_freeze_the_helper_reports_pauses_the_agents():
    now = time.time()
    _helper_report({"frozen": True, "freeze_id": "cd" * 16, "level": "trusted", "by": "auto", "in_effect": True,
                    "since": int(now)}, now)
    assert ssh_access.guard_findings("terminal")


@pytest.mark.parametrize("bad", [
    {"freeze": {"frozen": True, "freeze_id": "short", "level": "full", "by": "auto"}},
    {"freeze": {"frozen": True, "freeze_id": "ab" * 16, "level": "melted", "by": "auto"}},
    {"inventory": {"keys": [{"user": "ops", "fingerprint": "SHA256:x", "key_type": "ssh-ed25519"}], "complete": True}},
    {"events": [{"kind": "anything", "ts": 1}]},
    {"answered": ["not-hex"]},
])
def test_a_bad_report_part_is_refused(bad):
    with pytest.raises(ShieldApiError):
        report_part.validate({"level": "flag", **bad}, time.time())


def test_the_helper_s_report_of_a_raised_freeze_and_its_organisation_is_taken():
    """E3/K1: a report naming the new event kind and the pinned organisation must not be refused
    whole (one bad item refuses a report)."""
    now = time.time()
    part = report_part.validate({"level": "strict", "control": {"applied": True}, "freeze": None,
                                 "organisation": {"pinned": True, "machine_id": "m-1", "issued_at": 5, "error": None},
                                 "events": [{"kind": "freeze_upgraded", "ts": int(now), "freeze_id": "a" * 32, "level": "full", "by": "organisation"}]}, now)
    assert part["organisation"] == {"pinned": True, "machine_id": "m-1", "issued_at": 5, "error": None}
    report_part.record(part, now)
    assert any("full one" in event["text"] for event in events.recent())


def test_an_organisation_s_order_that_raised_a_held_freeze_is_not_carried_once_that_freeze_is_lifted():
    """Live round 4 (2026-12-10): the helper raised the person's trusted freeze to the organisation's full
    one and kept the held freeze's id, so this side never saw the order's id held. After the release lifted
    the freeze, the order's request was still carried and the machine read "frozen, not in effect" with its
    agents paused (for up to 30 days). The helper now answers the order's request id; this side drops it."""
    trusted = ssh_access.freeze("trusted", "local", "the person first")
    now = time.time()
    _helper_report({"frozen": True, "freeze_id": trusted.freeze_id, "level": "trusted", "by": "local", "in_effect": True,
                    "since": int(now)}, now)
    order = {"command_id": "cmd-7", "order_expires_at": int(now) + 600, "order_signature": "ab" * 64}
    requests.ask_freeze(dataclasses.replace(trusted, freeze_id="ef" * 16, level="full", by="organisation"), CODE_HASH, "", (), order)
    part = report_part.validate({"level": "flag", "control": {"applied": False}, "answered": ["ef" * 16],
                                 "freeze": {"frozen": True, "freeze_id": trusted.freeze_id, "level": "full", "by": "organisation",
                                            "in_effect": True, "since": int(now)}}, now)
    report_part.record(part, now)
    assert ssh_access.plan_part()["freeze"]["request"] is None
    _helper_report({"frozen": False, "freeze_id": trusted.freeze_id}, time.time())
    assert not ssh_access.freeze_state().frozen and ssh_access.guard_findings("x") == []


def test_a_stored_release_code_hash_that_is_not_ascii_refuses_the_code_never_an_error(monkeypatch):
    """The release code is checked against the hash the freeze request stored: a stored value that is not ASCII (a
    tampered or damaged file) refuses the code (403), never a TypeError from the comparison (the re-check sweep)."""
    ssh_access.freeze("full", "organisation", "incident", release_code_hash=CODE_HASH)
    monkeypatch.setattr(requests, "release_material", lambda freeze_id: requests.ReleaseMaterial("é" * 64, ""))
    with pytest.raises(ShieldApiError) as refused:
        ssh_access.unfreeze(by="code", release_code=CODE)
    assert refused.value.status == 403


# ------------------------------------------------------------------ what a freeze really does, part by part

front = load_blackbox("shields.front")
#: The Mac helper's word before and while it holds a freeze: it takes it, and can not close the network.
NO_NETWORK = {"supported": False, "applied": False, "in_effect": False, "error": "freezing this machine is not supported on this system yet"}


def _asked(name: str, body: dict) -> dict:
    return front.network_write(name, body)


def _taken(freeze_id: str, **said) -> dict:
    return {"frozen": True, "freeze_id": freeze_id, "level": "trusted", "by": "local", "reason": "away", **said}


def test_on_a_system_that_can_not_close_its_network_each_answer_says_so_and_the_freeze_lifts():
    now = time.time()
    _helper_report({**NO_NETWORK, "frozen": False, "error": None}, now)
    asked = _asked("freeze", {"reason": "away"})
    assert (asked["frozen"], asked["in_effect"], asked["agents_paused"], asked["network"]) == (True, False, True, "not_supported")
    assert "AI agents are paused" in asked["detail"] and "network stays open" in asked["detail"]
    _helper_report(_taken(asked["freeze_id"], **NO_NETWORK), now)   # the helper has TAKEN the freeze
    lifting = _asked("unfreeze", {"by": "local"})
    assert lifting["frozen"] and lifting["agents_paused"] and "until the helper confirms" in lifting["detail"], "asked, not lifted"
    _helper_report({**NO_NETWORK, "frozen": False, "freeze_id": asked["freeze_id"], "error": None}, now)
    lifted = front.freeze_status()
    assert (lifted["frozen"], lifted["agents_paused"], lifted["network"], lifted["detail"]) == (False, False, "", "")
    assert ssh_access.guard_findings("terminal") == []


@pytest.mark.parametrize("said, network", [
    ({"supported": True, "applied": True, "in_effect": True, "error": None}, "in_effect"),
    ({"supported": True, "applied": False, "in_effect": False, "error": "nft refused"}, "failed"),
])
def test_a_network_part_the_helper_measured_is_answered_as_measured(said, network):
    asked = _asked("freeze", {})
    assert asked["network"] == "unconfirmed", "no helper reports: nothing says the network is closed"
    _helper_report(_taken(asked["freeze_id"], **said), time.time())
    assert front.freeze_status()["network"] == network
    assert ("nft refused" in front.freeze_status()["detail"]) is (network == "failed")


def test_a_freeze_the_helper_has_not_taken_yet_waits():
    _helper_report({"supported": True, "frozen": False}, time.time())
    assert _asked("freeze", {})["network"] == "waiting"


def test_status_says_a_freeze_in_force_and_nothing_when_there_is_none(capsys):
    cli = load_blackbox("cli")
    cli._print_freeze()
    assert capsys.readouterr().out == ""
    _helper_report({**NO_NETWORK, "frozen": False, "error": None}, time.time())
    _asked("freeze", {"reason": "away"})
    cli._print_freeze()
    said = capsys.readouterr().out
    assert "!! FROZEN" in said and "AI agents are paused" in said and "network stays open" in said and "Network Shield page" in said


# ------------------------------------------------------------------ a helper gone silent or removed while it held a freeze

@pytest.fixture
def helper_gone():
    """The helper took a freeze, then reported nothing for longer than a report is believed; answers the freeze's id."""
    asked = _asked("freeze", {"reason": "away"})
    _helper_report(_taken(asked["freeze_id"], **NO_NETWORK), time.time() - 600)
    assert ssh_access.guard_findings("terminal") and front.freeze_status()["frozen"]
    return asked["freeze_id"]


def test_a_freeze_lifted_without_its_helper_reads_lifted_and_the_next_one_pauses_the_agents(helper_gone):
    lifted = _asked("unfreeze", {"by": "local"})
    assert (lifted["frozen"], lifted["agents_paused"]) == (False, False)
    assert front.freeze_status()["frozen"] is False, "the helper's last report must not keep it frozen"
    assert ssh_access.guard_findings("terminal") == []
    again = _asked("freeze", {"reason": "again"})
    assert again["frozen"] and again["freeze_id"] != helper_gone and again["agents_paused"]
    assert ssh_access.guard_findings("terminal"), "the next freeze pauses every agent"


def test_asking_for_a_freeze_always_pauses_the_agents_even_when_one_is_held(helper_gone):
    ssh_access.frozen_mark.remove()   # the pause was lost while the freeze is still held
    assert _asked("freeze", {})["freeze_id"] == helper_gone
    assert ssh_access.guard_findings("terminal")


def test_a_helper_that_comes_back_still_holding_the_freeze_is_believed(helper_gone):
    _asked("unfreeze", {"by": "local"})
    _helper_report(_taken(helper_gone, **NO_NETWORK), time.time())
    assert front.freeze_status()["frozen"] and ssh_access.guard_findings("terminal"), "the root helper decides"
