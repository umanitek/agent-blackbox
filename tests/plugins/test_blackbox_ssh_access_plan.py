"""SSH access in the root helper's plan and back from its report, and the panel's endpoints
(``shields/network/ssh_access``: plan_part, inventory, api; ``protect/enforcement``, ``protect/remote_lock``).

Contracts: the plan carries SSH access and the freeze with Network Shield OFF, and the helper
watches SSH while SSH access is strict; an organisation's controlled level with nothing approved
goes out refused (the lockout guard on the plan side); keys and sessions are judged against the
effective list — a certificate by its authority, a password login never approved, no key logged
"could not tell"; brute-force blocking is on at strict whatever its own switch says; lowering the
level, approving a key and lifting a freeze each wait for the person; the panel's read names the
fields a companion app uses.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields.network import mode as network_mode
from plugins.blackbox.shields.network.monitor import remote_access
from plugins.blackbox.shields.network.monitor.remote_access import catalog, names
from plugins.blackbox.shields.network.protect import enforcement, remote_lock
from plugins.blackbox.shields.network.ssh_access import (ApprovedEntry, OrganisationAccess, api, clear_organisation_access,
                                                       inventory, register_organisation_access, report_part, sessions)
from plugins.blackbox.shields.network.ssh_access import logins as inventory_module
from plugins.blackbox.shields.network.ssh_access import plan_part as ssh_access_plan_part

LAPTOP_FP = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ"
CA_FP = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE"
CA_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr"
OTHER_FP = "SHA256:" + "A" * 43


def _session(fingerprint="", method="publickey", ca="", user="ops", ip="198.51.100.4"):
    return {"id": f"ssh-900-{ip}-50000", "how": "ssh", "method": method, "fingerprint": fingerprint, "ca_fingerprint": ca,
            "user": user, "remote_ip": ip, "remote_port": 50000, "local_port": 22, "pid": 900, "started": int(time.time()) - 5,
            "processes": []}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    section: dict = {"ssh_level": "strict", "ssh_approved": [{"fingerprint": LAPTOP_FP, "users": ["ops"]},
                                                              {"kind": "authority", "public_key": CA_KEY}]}
    monkeypatch.setattr(network_mode, "stored_section", lambda: dict(section))
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=False))
    monkeypatch.setattr(enforcement, "_plan_cache", {"key": None, "plan": None})
    monkeypatch.setattr(catalog, "read", lambda: {"apps": [], "tunnels": []})
    monkeypatch.setattr(names, "host_name", lambda address: "")
    monkeypatch.setattr(names, "tailscale_name", lambda address: "")
    monkeypatch.setattr(inventory_module.nettop, "available", lambda: "not in tests")
    clear_organisation_access()
    yield section
    clear_organisation_access()


def test_the_plan_carries_ssh_access_and_the_helper_watches_with_the_shield_off():
    plan = enforcement.plan(network_mode.current(), None)
    assert plan["ssh_access"]["level"] == "strict" and plan["ssh_access"]["refused"] is None
    assert {e["fingerprint"] for e in plan["ssh_access"]["approved"]} == {LAPTOP_FP, CA_FP}
    assert plan["watch"] is True and plan["freeze"]["auto"]["level"] == "trusted"


def test_at_flag_with_the_shield_off_the_helper_still_watches_who_is_in_by_ssh(home):
    """Live round 3 (2026-12-10): at flag with Network Shield off — an organisation's machine's default — an
    intruder's live session reached neither the engine's session list, the organisation's heartbeat nor
    the incident report, because the remote watch ran only while the shield (or a controlled level)
    asked for it. SSH access always monitors SSH: its part asks the helper to watch."""
    home.update({"ssh_level": "flag", "ssh_approved": []})
    plan = enforcement.plan(network_mode.current(), None)
    assert plan["watch"] is False, "the shield's own watch (login files) stays off with the shield"
    assert plan["ssh_access"]["level"] == "flag" and plan["ssh_access"]["watch"] is True


def test_an_organisation_level_with_nothing_approved_goes_out_refused(home):
    home.update({"ssh_level": "flag", "ssh_approved": []})
    register_organisation_access(lambda: OrganisationAccess(
        name="Acme", level="maximum", approved=(), revoked_fingerprints=(), keep_reachable=("203.0.113.5",),
        auto_freeze_level="full", release_public_key="", local_entries_allowed=False))
    plan = enforcement.plan(network_mode.current(), None)
    assert plan["ssh_access"]["level"] == "maximum" and "nobody could log in" in plan["ssh_access"]["refused"]
    assert plan["freeze"]["auto"] == {"level": "full", "release_public_key": "", "organisation": "Acme",
                                      "keep_reachable": ["203.0.113.5"], "release_code_hash": ""}


def test_keys_are_judged_against_the_effective_list():
    now = time.time()
    part = report_part.validate({"level": "strict", "inventory": {"keys": [
        {"user": "ops", "fingerprint": LAPTOP_FP, "key_type": "ssh-ed25519", "comment": "laptop", "file": "/home/ops/.ssh/authorized_keys"},
        {"user": "root", "fingerprint": LAPTOP_FP, "key_type": "ssh-ed25519", "comment": "", "file": "/root/.ssh/authorized_keys"},
        {"user": "ops", "fingerprint": OTHER_FP, "key_type": "ssh-rsa", "comment": "unknown", "file": "/home/ops/.ssh/authorized_keys"},
    ], "complete": False, "reason": "/home/x/.ssh/authorized_keys could not be read", "read_at": int(now)}}, now)
    report_part.record(part, now)
    found = inventory()
    assert [key.approved for key in found.keys] == [True, False, False], "approved for ops only"
    assert not found.complete and found.reason


def test_an_inventory_never_reported_is_incomplete_not_empty():
    found = inventory()
    assert found.keys == () and not found.complete and found.reason


def test_sessions_are_judged_by_key_by_authority_and_never_by_password():
    remote_access.record(remote_access.validate({"snapshot": {"sessions": [
        _session(LAPTOP_FP), _session(OTHER_FP, ip="198.51.100.5"), _session(method="password", ip="198.51.100.6"),
        _session(fingerprint=OTHER_FP, ca=CA_FP, ip="198.51.100.7"), _session(ip="198.51.100.8"),
    ], "services": {}}, "events": [], "lock_active": False}, time.time()), time.time())
    assert [(s.direction, s.approved) for s in sessions()] == [("in", True), ("in", False), ("in", False), ("in", True), ("in", None)]


def test_brute_force_blocking_is_on_at_strict_whatever_its_own_switch_says():
    now = time.time()
    failures = [{"kind": "remote-auth-failed", "ts": int(now), "how": "ssh", "method": "password", "user": "root",
                 "remote_ip": "203.0.113.66"}] * 6
    remote_access.record(remote_access.validate({"snapshot": {"sessions": [], "services": {}}, "events": failures,
                                                 "lock_active": False}, now), now)
    assert remote_lock.check_failures(now) == ["203.0.113.66"]
    assert "203.0.113.66" in enforcement.plan(network_mode.current(), None)["remote"]["block"], "applied with the shield off"


def test_brute_force_blocking_never_blocks_the_organisations_server():
    """Live bench round (2026-12-10): failed logins from the organisation's server blocked it, cutting a
    frozen machine off from its organisation. Its keep_reachable addresses are never auto-blocked."""
    register_organisation_access(lambda: OrganisationAccess(
        name="Acme", level="strict", approved=(ApprovedEntry(fingerprint=LAPTOP_FP, kind="key", public_key="", users=("ops",), sources=(), label="",
                                origin="organisation", expires_at=0),),
        revoked_fingerprints=(), keep_reachable=("203.0.113.5", "198.51.100.0/28"), auto_freeze_level="full",
        release_public_key="", local_entries_allowed=False))
    now = time.time()
    failures = [{"kind": "remote-auth-failed", "ts": int(now), "how": "ssh", "method": "publickey", "user": "blackbox-inspect",
                 "remote_ip": ip} for ip in ("203.0.113.5", "198.51.100.9", "203.0.113.66") for _ in range(6)]
    remote_access.record(remote_access.validate({"snapshot": {"sessions": [], "services": {}}, "events": failures,
                                                 "lock_active": False}, now), now)
    assert remote_lock.check_failures(now) == ["203.0.113.66"], "a stranger is still blocked"
    blocked = enforcement.plan(network_mode.current(), None)["remote"]["block"]
    assert "203.0.113.5" not in blocked and "198.51.100.9" not in blocked
    assert any("organisation's server" in a["text"] for a in remote_access.alerts())


def test_weakening_writes_wait_for_the_person():
    assert api.JUDGES["ssh-settings"]({"level": "flag"}) == ["Lower SSH access from strict to flag"]
    assert api.JUDGES["ssh-settings"]({"level": "maximum"}) == []
    assert api.JUDGES["ssh-settings"]({"approved": [{"fingerprint": OTHER_FP}]})
    assert api.JUDGES["ssh-key-approve"]({"fingerprint": OTHER_FP})
    assert api.JUDGES["unfreeze"]({"by": "local"}) == [], "nothing to lift"


def test_the_panel_read_names_what_a_companion_app_uses():
    view = api.view()
    for field in ("level", "organisation", "inventory", "approved", "local", "sessions", "freeze"):
        assert field in view
    assert set(view["freeze"]) >= {"frozen", "freeze_id", "level", "by", "in_effect", "organisation"}
    assert api.READS["freeze"]()["frozen"] is False


def test_the_organisation_s_signed_statement_is_passed_to_the_helper_untouched(monkeypatch):
    """Review round 3 (E3): root verifies the statement against the key it pinned; this side only carries it."""
    org = OrganisationAccess(name="Acme", level="strict", approved=(), revoked_fingerprints=(), keep_reachable=(),
                             auto_freeze_level="trusted", release_public_key="", local_entries_allowed=True,
                             statement='{"machine_id": "m-1"}', statement_signature="cd" * 64)
    register_organisation_access(lambda: org)
    assert ssh_access_plan_part()["organisation"] == {"statement": '{"machine_id": "m-1"}', "signature_hex": "cd" * 64}
    register_organisation_access(lambda: OrganisationAccess(**{**org.__dict__, "auto_release_code_hash": "ab" * 32}))
    assert ssh_access_plan_part()["freeze"]["auto"]["release_code_hash"] == "ab" * 32, "E11: an offline code for automatic freezes"
    clear_organisation_access()
    assert ssh_access_plan_part()["organisation"] == {"statement": "", "signature_hex": ""}


def test_a_name_that_stops_resolving_keeps_its_last_addresses(monkeypatch):
    """Review round 3 (E11): DNS down (or closed by a freeze) must not drop the organisation's server
    out of the list kept reachable."""
    import importlib
    from plugins.blackbox.shields.network.ssh_access import freezing
    part = importlib.import_module("plugins.blackbox.shields.network.ssh_access.plan_part")
    answers = {"core.example.test": ["198.51.100.7"]}
    monkeypatch.setattr(freezing, "_resolve", lambda host: answers.get(host, []))
    monkeypatch.setattr(part, "_last_good", {})
    assert part._reachable(("core.example.test",), 1000.0) == ["198.51.100.7"]
    answers.clear()
    assert part._reachable(("core.example.test",), 1000.0 + part.RESOLVE_SECONDS + 1) == ["198.51.100.7"]


def test_the_plan_names_every_event_kind_its_report_reads_and_only_those():
    """LES-226 (review finding): the report check refuses the whole ``ssh_access`` part on a kind it does
    not know, so the root helper sends only the kinds the plan names (an older plugin names none and is
    sent only the first eight). Every kind named is one this side's report takes."""
    named = enforcement.plan(network_mode.current(), None)["ssh_access"]["event_kinds"]
    assert named and len(set(named)) == len(named)
    now = time.time()
    for kind in named:
        report_part.validate({"level": "strict", "freeze": None, "events": [{"kind": kind, "ts": now - 1}]}, now)
    assert "ssh_control_refused" in named and "organisation_statement_refused" in named
