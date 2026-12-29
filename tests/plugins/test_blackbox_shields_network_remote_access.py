"""Network Shield's remote access: who is in this machine and how,
Lock remote access, brute-force auto-block, blocked addresses and ending a session.

Contracts: the helper's ``remote`` report part is validated strictly (one bad item refuses the
whole report and nothing is kept); a valid one shows as live sessions with who / how / duration;
failed logins count per source in a window and auto-block only when switched on (never an
always-allowed address); the plan's remote part is all-off while the shield is off and follows
the lock (relay domains refused only with DNS Shield) — switching the lock off undoes it; ending
a session accepts only a live session of a kind with its own process, once, expiring; remote-
control apps and tunnels are recognised by the program; the reads and writes refuse while off —
except while SSH access (strict or maximum) keeps the remote part in force with the shield off: the
page is open exactly while the plan applies its blocks, so a block in force can always be seen and
lifted (BB-018).
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.kernel import system_helper
from plugins.blackbox.shields.network import mode as network_mode
from plugins.blackbox.shields.shield_api import ShieldApiError
from plugins.blackbox.shields.network import api, notices as network_notices
from plugins.blackbox.shields.network.monitor import remote_access
from plugins.blackbox.shields.network.monitor.platform import linux, macos, unsupported
from plugins.blackbox.shields.network.monitor.remote_access import catalog, names, records
from plugins.blackbox.shields.network.protect import enforcement, enforcer_status, remote_lock
from plugins.blackbox.shields.network.respond import sessions

NOW = 1_795_219_000.0
SESSION = {"id": "ssh-812-192.168.64.1-52344", "how": "ssh", "method": "publickey", "fingerprint": "SHA256:AbC123",
           "user": "admin", "remote_ip": "192.168.64.1", "remote_port": 52344, "local_port": 22, "pid": 812,
           "started": int(NOW) - 90, "processes": [{"pid": 813, "name": "zsh", "path": "/bin/zsh"}]}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(enforcement, "_plan_cache", {"key": None, "plan": None})
    monkeypatch.setattr(catalog, "read", lambda: {"apps": [], "tunnels": []})   # no ps / nettop in tests
    monkeypatch.setattr(names, "host_name", lambda address: "")                   # no reverse DNS in tests
    monkeypatch.setattr(names, "tailscale_name", lambda address: "")
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True))
    return tmp_path


def _report(remote=None, **extra):
    body = {"running": True, "dns_active": False, "firewall_active": False, **extra}
    if remote is not None:
        body["remote"] = remote
    return body


def _remote(sessions=(SESSION,), events=(), services=None):
    return {"snapshot": {"sessions": list(sessions), "services": services or {"remote_login": True}},
            "events": list(events), "lock_active": False}


def _failed(ip, ts=NOW, user="root"):
    return {"kind": "remote-auth-failed", "ts": int(ts), "how": "ssh", "method": "password", "user": user, "remote_ip": ip}


# ------------------------------------------------------------------ the helper's report


@pytest.mark.parametrize("bad", [
    {**SESSION, "how": "telepathy"},
    {**SESSION, "id": "ssh 812; rm -rf /"},
    {**SESSION, "processes": [{"pid": 1, "name": "zsh", "path": "/bin/zsh\nsecret"}]},
    {**SESSION, "processes": [{"pid": 1, "name": "x", "path": "/x"}] * 21},
    {**SESSION, "user": "a b"},
    {**SESSION, "remote_ip": "not-an-ip"},
])
def test_a_bad_session_refuses_the_whole_report_and_nothing_is_kept(bad):
    with pytest.raises(ShieldApiError) as refused:
        enforcement.record_report(_report(_remote(sessions=[bad])), now=NOW)
    assert refused.value.status == 400
    assert remote_access.live_sessions(NOW) == [] and enforcer_status.read_state() == {}


def test_a_bad_event_refuses_the_report():
    with pytest.raises(ShieldApiError):
        enforcement.record_report(_report(_remote(events=[{"kind": "remote-session-new", "ts": int(NOW), "session_id": "x"}])), now=NOW)


def test_a_valid_report_shows_who_is_in_and_how():
    enforcement.record_report(_report(_remote(events=[{"kind": "remote-session-new", "ts": int(NOW), **{k: SESSION[k] for k in (
        "how", "method", "user", "remote_ip", "remote_port")}, "session_id": SESSION["id"], "reason": ""}])), now=NOW)
    view = remote_access.view(NOW)
    session = view["sessions"][0]
    assert (session["how_label"], session["user"], session["who"]["ip"], session["duration"]) == ("SSH", "admin", "192.168.64.1", 90)
    assert session["processes"][0]["path"] == "/bin/zsh" and view["services"]["remote_login"] is True and view["watching"]
    assert view["recent"][0]["text"] == "Someone logged in over SSH as admin from 192.168.64.1 with a key."


def test_a_report_without_the_remote_part_is_fine_and_a_stale_snapshot_shows_no_one():
    enforcement.record_report(_report(), now=NOW)
    enforcement.record_report(_report(_remote()), now=NOW)
    assert remote_access.live_sessions(NOW + records.STALE_AFTER_SECONDS + 1) == []


# ------------------------------------------------------------------ failed logins and auto-block


def test_failed_logins_count_per_source_and_auto_block_only_when_switched_on():
    events = [_failed("203.0.113.9", NOW - i) for i in range(5)] + [_failed("198.51.100.7", NOW)]
    enforcement.record_report(_report(_remote(events=events)), now=NOW)
    assert remote_lock.settings(NOW)["blocked"] == [], "off by default"
    view = remote_access.view(NOW)
    assert view["failed_logins"][0]["ip"] == "203.0.113.9" and view["failed_logins"][0]["count"] == 5
    assert sum(view["failed_timeline"]) == 6
    remote_lock.update({"brute_force": {"enabled": True, "failures": 5, "window_minutes": 10}})
    assert remote_lock.check_failures(NOW) == ["203.0.113.9"]
    assert remote_lock.check_failures(NOW) == [], "blocked once"
    assert remote_lock.plan_part(True, NOW)["block"] == ["203.0.113.9"]
    assert any(alert["kind"] == "remote-auto-blocked" for alert in remote_access.alerts())


def test_an_unblocked_address_is_blocked_again_only_for_new_failures():
    """E2E B6 (bb-e2e-1121): unblocking kept the address's failure history, so the next check
    blocked it again at once. Failures before the unblock are forgiven; new ones still count."""
    enforcement.record_report(_report(_remote(events=[_failed("203.0.113.9", NOW - i) for i in range(5)])), now=NOW)
    remote_lock.update({"brute_force": {"enabled": True, "failures": 5, "window_minutes": 10}})
    assert remote_lock.check_failures(NOW) == ["203.0.113.9"]
    remote_lock.unblock("203.0.113.9", now=NOW + 1)
    assert remote_lock.check_failures(NOW + 2) == [], "the old failures no longer count"
    later = NOW + 60
    enforcement.record_report(_report(_remote(events=[_failed("203.0.113.9", later - i) for i in range(5)])), now=later)
    # Storing the report runs the auto-block check itself.
    assert [b["ip"] for b in remote_lock.settings(later)["blocked"]] == ["203.0.113.9"], "five new failures block it again"


def test_a_block_that_ended_comes_back_only_for_new_failures():
    """BB-232: a block shorter than the counting window ended while the failures behind it were still inside the window,
    so the next check blocked the address again with no new failed login."""
    remote_lock.update({"brute_force": {"enabled": True, "failures": 5, "window_minutes": 10, "block_minutes": 5}})
    enforcement.record_report(_report(_remote(events=[_failed("203.0.113.9", NOW - i) for i in range(5)])), now=NOW)
    assert [b["ip"] for b in remote_lock.settings(NOW)["blocked"]] == ["203.0.113.9"]
    ended = NOW + 5 * 60 + 1
    assert remote_lock.check_failures(ended) == [] and remote_lock.settings(ended)["blocked"] == [], "it ended"
    enforcement.record_report(_report(_remote(events=[_failed("203.0.113.9", ended + i) for i in range(4)])), now=ended + 4)
    assert remote_lock.settings(ended + 4)["blocked"] == [], "four new ones are not five"
    enforcement.record_report(_report(_remote(events=[_failed("203.0.113.9", ended + 5)])), now=ended + 5)
    assert [b["ip"] for b in remote_lock.settings(ended + 5)["blocked"]] == ["203.0.113.9"], "the fifth new one blocks it again"


def test_a_flood_of_addresses_can_not_grow_the_stored_state_without_end():
    many = {f"2001:db8::{i:x}": NOW - i for i in range(1, remote_lock.MAX_BLOCKED + 50)}
    kept = remote_lock._prune({"blocked": [], "end": [], "forgiven": many}, NOW)["forgiven"]
    assert len(kept) == remote_lock.MAX_BLOCKED and "2001:db8::1" in kept, "the newest are kept"


def test_the_gateway_is_never_auto_blocked_and_the_person_is_told(monkeypatch):
    """E2E S4 (bb-e2e-1121): behind NAT every failed login comes from the router's address;
    auto-blocking it would cut off every remote connection. It is reported, never blocked."""
    from plugins.blackbox.shields.network.monitor import gateways
    monkeypatch.setattr(gateways, "addresses", lambda now=None: frozenset({"192.168.64.1"}))
    remote_lock.update({"brute_force": {"enabled": True, "failures": 3}})
    enforcement.record_report(_report(_remote(events=[_failed("192.168.64.1", NOW - i) for i in range(6)])), now=NOW)
    assert remote_lock.check_failures(NOW) == [] and remote_lock.settings(NOW)["blocked"] == []
    assert any(alert["kind"] == "remote-gateway-not-blocked" for alert in remote_access.alerts())


def test_the_gateway_is_read_from_the_routing_table():
    from plugins.blackbox.shields.network.monitor import gateways
    table = ("Destination        Gateway            Flags  Netif\n"
             "default            192.168.1.1        UGScg  en0\n"
             "default            fe80::1%en0        UGcIg  en0\n"
             "default            link#14            UCSIg  bridge100\n"
             "127.0.0.1          127.0.0.1          UH     lo0\n")
    assert gateways.parse(table) == {"192.168.1.1", "fe80::1"}
    assert gateways.parse("") == frozenset()


def test_an_always_allowed_address_is_never_auto_blocked(monkeypatch):
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True, allow=("203.0.113.9",)))
    enforcement.record_report(_report(_remote(events=[_failed("203.0.113.9", NOW - i) for i in range(6)])), now=NOW)
    remote_lock.update({"brute_force": {"enabled": True, "failures": 3}})
    assert remote_lock.check_failures(NOW) == []


@pytest.mark.parametrize("bad", [{"lock": "yes"}, {"brute_force": {"failures": 1}}, {"brute_force": {"window_minutes": 999}},
                                 {"brute_force": {"enabled": "on"}}, {"brute_force": []}])
def test_invalid_settings_are_refused_and_nothing_changes(bad):
    with pytest.raises(ShieldApiError):
        remote_lock.update(bad)
    assert remote_lock.settings()["lock"] is False and remote_lock.settings()["brute_force"] == remote_lock.DEFAULT_BRUTE_FORCE


def test_blocks_validate_expire_and_unblock():
    for bad in ("127.0.0.1", "::", "nonsense"):
        with pytest.raises(ShieldApiError):
            remote_lock.block(bad)
    remote_lock.block("203.0.113.9", 5, now=NOW)
    assert remote_lock.plan_part(True, NOW)["block"] == ["203.0.113.9"]
    assert remote_lock.plan_part(True, NOW + 301)["block"] == [], "expired"
    remote_lock.block("203.0.113.9", 60, now=NOW)
    remote_lock.unblock("203.0.113.9")
    assert remote_lock.plan_part(True, NOW)["block"] == []



def test_blocking_an_address_again_never_shortens_its_block():
    """Review (1.10 whole-branch, security 7): a 5-minute block by hand replaced a 7-day automatic block of the same
    address, a weakening with no hold. A re-block keeps the later expiry, and the reason that goes with it; only
    unblock (the person's own control) ends a block early."""
    week = 7 * 24 * 60
    remote_lock.block("203.0.113.9", week, "5 failed logins", now=NOW)
    shown = remote_lock.block("203.0.113.9", 5, now=NOW + 60)
    assert remote_lock.plan_part(True, NOW + 3600)["block"] == ["203.0.113.9"], "still blocked after the 5 minutes"
    [entry] = shown["blocked"]
    assert (entry["until"], entry["reason"]) == (NOW + week * 60, "5 failed logins")
    # A longer re-block lengthens it.
    remote_lock.block("203.0.113.9", week, now=NOW + 3600)
    [entry] = remote_lock.settings(NOW + 3600)["blocked"]
    assert entry["until"] == NOW + 3600 + week * 60

# ------------------------------------------------------------------ the plan: lock and undo


def test_the_remote_part_is_all_off_while_the_shield_is_off_and_the_lock_undoes():
    remote_lock.update({"lock": True})
    remote_lock.block("203.0.113.9", 60)
    off = enforcement.plan(network_mode.build(protections=(network_mode.DNS,)), None)
    assert off["remote"] == {"lock": False, "block": [], "end": []}
    on = enforcement.plan(network_mode.build(enabled=True, protections=(network_mode.DNS,)), None)
    assert on["remote"]["lock"] is True and on["remote"]["block"] == ["203.0.113.9"]
    assert "teamviewer.com" in on["dns"]["block"], "relay domains refused through DNS Shield while locked"
    without_dns = enforcement.plan(network_mode.build(enabled=True, protections=(network_mode.FIREWALL,)), None)
    assert without_dns["dns"]["block"] == [] and without_dns["remote"]["lock"] is True
    remote_lock.update({"lock": False})
    undone = enforcement.plan(network_mode.build(enabled=True, protections=(network_mode.DNS,)), None)
    assert undone["remote"]["lock"] is False and "teamviewer.com" not in undone["dns"]["block"]
    assert undone["version"] != on["version"]


# ------------------------------------------------------------------ ending a session


@pytest.fixture
def ends_sessions(monkeypatch):
    """A system whose helper ends sessions (macOS), whichever one runs the test."""
    monkeypatch.setattr(remote_lock, "ENDABLE", macos.ENDABLE_SESSIONS)


def test_where_the_helper_ends_no_session_the_request_is_refused_not_answered_as_done(monkeypatch):
    """BB-237: on Linux the request was queued and answered as applied while the session went on."""
    monkeypatch.setattr(remote_lock, "ENDABLE", linux.ENDABLE_SESSIONS)
    with pytest.raises(ShieldApiError) as refused:
        remote_lock.request_end(SESSION, now=NOW)
    assert refused.value.status == 409 and "block its address" in str(refused.value).lower()
    assert remote_lock.plan_part(True, NOW)["end"] == []


def test_the_remote_read_says_which_sessions_this_system_lists_and_ends(monkeypatch):
    monkeypatch.setattr(remote_lock, "ENDABLE", linux.ENDABLE_SESSIONS)
    monkeypatch.setattr(remote_access, "LISTED", linux.LISTED_SESSIONS)
    view = api.remote(None, {})
    assert (view["listed_kinds"], view["endable_kinds"]) == (["ssh"], [])


def test_every_kind_a_system_names_is_one_the_report_knows():
    for system in (macos, linux, unsupported):
        assert set(system.ENDABLE_SESSIONS) <= set(system.LISTED_SESSIONS) <= set(records.HOWS)


def test_only_a_live_session_with_its_own_process_can_be_ended_once(ends_sessions):
    with pytest.raises(ShieldApiError) as gone:
        sessions.end_session({"session_id": SESSION["id"]})
    assert gone.value.status == 404
    tailnet = {**SESSION, "id": "tailscale-ssh-50-100.101.102.103-7000", "how": "tailscale-ssh", "pid": 50}
    enforcement.record_report(_report(_remote(sessions=[SESSION, tailnet])), now=NOW)
    with pytest.raises(ShieldApiError) as shared:
        remote_lock.request_end(tailnet, now=NOW)
    assert shared.value.status == 409
    remote_lock.request_end(SESSION, now=NOW)
    remote_lock.request_end(SESSION, now=NOW)
    assert remote_lock.plan_part(True, NOW)["end"] == [{"session_id": SESSION["id"], "pid": 812, "started": SESSION["started"]}]
    assert remote_lock.plan_part(True, NOW + remote_lock.END_EXPIRES_SECONDS + 1)["end"] == [], "a request expires"


def test_a_session_named_after_launchd_is_refused_before_it_is_queued(ends_sessions):
    """E2E B5 (bb-e2e-1121): an SSH session attributed to launchd (pid 1) answered "requested", and
    the helper — which never ends pid 1 — silently refused. It is refused in the window now."""
    for pid in (0, 1):
        with pytest.raises(ShieldApiError) as refused:
            remote_lock.request_end({**SESSION, "pid": pid}, now=NOW)
        assert refused.value.status == 409
    assert remote_lock.plan_part(True, NOW)["end"] == []


# ------------------------------------------------------------------ apps and tunnels


def test_remote_control_apps_and_tunnels_are_recognised_by_the_program():
    found = catalog.detect([
        catalog.Running(10, "/Applications/TeamViewer.app/Contents/MacOS/TeamViewer", connected=True),
        catalog.Running(11, "/Applications/AnyDesk.app/Contents/MacOS/helper"),
        catalog.Running(12, "/opt/homebrew/bin/ngrok", connected=True),
        catalog.Running(13, "/usr/bin/ssh", listening=(1080,)),
        catalog.Running(14, "/usr/bin/ssh"),
        catalog.Running(15, "/Applications/Safari.app/Contents/MacOS/Safari", connected=True),
    ])
    apps = {app["id"]: app for app in found["apps"]}
    assert apps["teamviewer"]["active"] and not apps["anydesk"]["active"] and len(apps) == 2
    tunnels = {tunnel["id"]: tunnel for tunnel in found["tunnels"]}
    assert tunnels["ngrok"]["active"] and tunnels["ssh-forward-13"]["ports"] == [1080] and "ssh-forward-14" not in tunnels


def test_tailscale_status_names_each_machine():
    names_by_ip = names.parse_tailscale('{"Self": {"HostName": "Alex Mac 64", "TailscaleIPs": ["100.64.0.9"]},'
                                        ' "Peer": {"k": {"HostName": "Main Mac", "TailscaleIPs": ["100.101.102.103", "fd7a::1"]}}}')
    assert names_by_ip == {"100.64.0.9": "Alex Mac 64", "100.101.102.103": "Main Mac", "fd7a::1": "Main Mac"}
    assert names.parse_tailscale("not json") == {}


# ------------------------------------------------------------------ off


def test_the_remote_reads_and_writes_refuse_while_the_shield_is_off(monkeypatch):
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build())
    for call in (lambda: api.remote(None, {}), lambda: api.API.writes["end-session"](None, {"session_id": "x"}),
                 lambda: api.API.writes["remote-settings"](None, {"lock": True})):
        with pytest.raises(ShieldApiError) as refused:
            call()
        assert refused.value.status == 409


def test_with_the_shield_off_an_auto_block_ssh_access_applies_can_be_seen_and_lifted(monkeypatch):
    """BB-018 (live round 4, 2026-12-10): at SSH access strict with Network Shield off, failed logins
    auto-blocked an address and the block was in force, but the remote-access read and
    ``unblock-address`` answered 409 "Switch Network Shield on" — only the block's expiry lifted it."""
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=False))
    monkeypatch.setattr(network_mode, "stored_section", lambda: {"ssh_level": "strict"})
    now = time.time()
    failures = [_failed("203.0.113.66", now - i) for i in range(6)]
    remote_access.record(remote_access.validate(_remote(sessions=(), events=failures), now), now)
    assert remote_lock.check_failures(now) == ["203.0.113.66"]
    assert "203.0.113.66" in enforcement.plan(network_mode.current(), None)["remote"]["block"], "in force, shield off"

    assert [b["ip"] for b in api.remote(None, {})["blocked"]] == ["203.0.113.66"], "the person sees the block"
    api.API.writes["unblock-address"](None, {"ip": "203.0.113.66"})
    assert enforcement.plan(network_mode.current(), None)["remote"]["block"] == [], "and lifts it"


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("level", ["flag", "strict", "maximum"])
def test_the_remote_access_page_is_open_exactly_while_the_plan_applies_its_blocks(monkeypatch, enabled, level):
    """BB-018: one definition of "the remote part is in force" for the plan and for the page, so a
    block the helper applies is never out of the person's reach (and the page never offers controls
    that apply nothing)."""
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=enabled))
    monkeypatch.setattr(network_mode, "stored_section", lambda: {"ssh_level": level})
    remote_lock.block("198.51.100.9", 60)
    applied = "198.51.100.9" in enforcement.plan(network_mode.current(), None)["remote"]["block"]
    try:
        api.remote(None, {})
        open_now = True
    except ShieldApiError as refused:
        assert refused.status == 409
        open_now = False
    assert open_now == applied, f"shield {'on' if enabled else 'off'}, SSH access {level}"


def test_the_status_says_remote_access_is_locked_only_while_the_helper_reports_it_applied():
    """Review 2026-11-21, finding 6b: enforcer_status.summary() had no remote_lock_active, so the
    posture check marked Remote Login "bad" while Blackbox's lock was on."""
    import time as _time
    now = _time.time()
    records.record(records.validate({"snapshot": {"sessions": [], "services": {"remote_login": True}}, "events": [],
                                     "lock_active": True}, now), now)
    assert enforcer_status.summary(now=now)["remote_lock_active"] is True
    stale = now + records.STALE_AFTER_SECONDS + 1
    assert enforcer_status.summary(now=stale)["remote_lock_active"] is False, "a helper that stopped reporting is not a lock"


def _lock_read(monkeypatch, *, reported_ago=0.0, installed=True, active=False, error=None):
    """The remote read with the lock saved, after a helper report made *reported_ago* seconds ago (None: never)."""
    monkeypatch.setattr(system_helper, "installed", lambda: installed)
    remote_lock.update({"lock": True})
    if reported_ago is not None:
        part = {**_remote(sessions=()), "lock_active": active}
        results = {"remote_lock": {"applied": active, "error": error}}
        enforcement.record_report(_report(part, protections=results), now=time.time() - reported_ago)
    view = api.remote(None, {})
    return view["lock"], view["lock_active"], view["lock_error"]


def test_the_remote_read_says_the_lock_is_in_force_only_from_a_fresh_report(monkeypatch):
    """BB-375 (LES-166): saved is not in force; a helper that went quiet leaves its last answer behind, never "locked"."""
    assert _lock_read(monkeypatch, active=True) == (True, True, "")
    saved, active, why = _lock_read(monkeypatch, active=True, reported_ago=records.STALE_AFTER_SECONDS + 5)
    assert (saved, active) == (True, False) and "not reporting" in why


def test_the_remote_read_says_why_a_saved_lock_is_not_in_force(monkeypatch):
    assert _lock_read(monkeypatch) == (True, False, ""), "the helper has not taken it yet: no failure to name"
    assert _lock_read(monkeypatch, error="nft is missing") == (True, False, "nft is missing")
    assert "not installed" in _lock_read(monkeypatch, installed=False)[2]
    remote_lock.update({"lock": False})
    assert api.remote(None, {})["lock_error"] == "", "no lock is wanted: nothing failed"


def test_a_helper_that_never_reported_has_not_locked_anything(monkeypatch):
    saved, active, why = _lock_read(monkeypatch, reported_ago=None)
    assert (saved, active) == (True, False) and "not reporting" in why


def test_a_macos_system_program_is_never_taken_for_a_remote_control_app():
    """E2E 2026-11-21: Apple's Spotlight helper .../CoreParsec.framework/parsecd showed as "Parsec"."""
    found = catalog.detect([
        catalog.Running(434, "/System/Library/PrivateFrameworks/CoreParsec.framework/parsecd", connected=True),
        catalog.Running(20, "/Applications/Parsec.app/Contents/MacOS/parsecd", connected=True),
    ])
    parsec = [app for app in found["apps"] if app["id"] == "parsec"]
    assert len(parsec) == 1 and parsec[0]["pids"] == [20]


@pytest.mark.parametrize("switch", [True, False])
@pytest.mark.parametrize("level", ["flag", "strict", "maximum"])
def test_the_page_reads_auto_block_as_in_force_exactly_while_failures_are_blocked(monkeypatch, switch, level):
    """BB-026 (live round 5, 2026-12-10): at SSH access strict the remote-access read said
    ``brute_force.enabled: false`` while auto-block was refusing addresses. The read reports what
    is in force, from the one definition :func:`remote_lock.check_failures` acts on (LES-225)."""
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True))
    monkeypatch.setattr(network_mode, "stored_section", lambda: {"ssh_level": level})
    remote_lock.update({"brute_force": {"enabled": switch}})
    now = time.time()
    remote_access.record(remote_access.validate(_remote(sessions=(), events=[_failed("203.0.113.77", now - i) for i in range(6)]), now), now)
    blocked = remote_lock.check_failures(now) == ["203.0.113.77"]

    shown = api.remote(None, {})["auto_block"]
    assert shown["in_force"] is blocked, f"switch {switch}, SSH access {level}"
    assert shown["because"] == ("switch" if switch else "ssh-access" if blocked else "")
    assert api.remote(None, {})["brute_force"]["enabled"] is switch, "the switch itself still reads as set"


def test_the_owner_can_not_block_the_organisations_server_a_freeze_keeps_reachable(monkeypatch):
    """LES-212, decided for the manual block too: an owner's block of an address inside the organisation's server (what
    a freeze keeps reachable, and what can release it) is refused with nothing stored, as the automatic block never
    blocks it; any other address is blocked as before."""
    from plugins.blackbox.shields.network import ssh_access
    monkeypatch.setattr(ssh_access, "organisation_reachable", lambda now=None: ["198.51.100.0/24"])
    with pytest.raises(ShieldApiError) as refused:
        sessions.block_address({"ip": "198.51.100.7"})
    assert "organisation" in str(refused.value) and remote_lock.settings()["blocked"] == []
    assert [row["ip"] for row in sessions.block_address({"ip": "203.0.113.9"})["blocked"]] == ["203.0.113.9"]


#: The spellings of an organisation address an IPv6 network carries (the review of the manual block): IPv4-mapped in
#: three forms, the old IPv4-compatible form, and NAT64's well-known prefix (on a NAT64 network the organisation's
#: traffic really comes from 64:ff9b::<its address>).
CARRIED = ("::ffff:198.51.100.7", "::FFFF:C633:6407", "0:0:0:0:0:ffff:c633:6407", "::198.51.100.7", "64:ff9b::198.51.100.7")


@pytest.mark.parametrize("spelling", CARRIED)
def test_no_ipv6_spelling_of_the_organisations_server_can_be_blocked_by_hand(monkeypatch, spelling):
    from plugins.blackbox.shields.network import ssh_access
    monkeypatch.setattr(ssh_access, "organisation_reachable", lambda now=None: ["198.51.100.0/24"])
    with pytest.raises(ShieldApiError):
        sessions.block_address({"ip": spelling})
    assert remote_lock.settings()["blocked"] == []


@pytest.mark.parametrize("spelling", CARRIED)
def test_failed_logins_from_an_ipv6_spelling_of_the_organisations_server_are_never_auto_blocked(monkeypatch, spelling):
    from plugins.blackbox.shields.network import ssh_access
    monkeypatch.setattr(ssh_access, "organisation_reachable", lambda now=None: ["198.51.100.0/24"])
    enforcement.record_report(_report(_remote(events=[_failed(spelling, NOW - i) for i in range(6)])), now=NOW)
    remote_lock.update({"brute_force": {"enabled": True, "failures": 3}})
    assert remote_lock.check_failures(now=NOW) == [] and remote_lock.settings(NOW)["blocked"] == []


# ------------------------------------------------------------------ a connection is not a login (BB-428)

SSHD = [{"pid": 814, "name": "sshd-session", "path": "/usr/libexec/sshd-session"}, {"pid": 815, "name": "sshd-auth", "path": "/usr/libexec/sshd-auth"}]
WAITING = {**SESSION, "user": "", "method": "", "fingerprint": "", "processes": SSHD}


def _news(kind="remote-session-new", session=WAITING, ts=NOW):
    return {"kind": kind, "ts": int(ts), "session_id": session["id"], "reason": "closed" if kind.endswith("ended") else "",
            **{key: session[key] for key in ("how", "method", "user", "remote_ip", "remote_port")}}


def _told():
    return [(alert["kind"], alert["severity"], alert["text"]) for alert in remote_access.alerts()]


LOGIN = ("remote-session-new", "high", "Someone logged in over SSH as admin from 192.168.64.1 with a key.")
CONNECTED = ("remote-connection-new", "info", "Something connected to SSH from 192.168.64.1 and has not signed in.")


@pytest.fixture
def on_a_mac(monkeypatch):
    monkeypatch.setattr(remote_access.platform, "NEWS_BEFORE_SIGN_IN", macos.NEWS_BEFORE_SIGN_IN)


def test_a_connection_nobody_signs_in_on_is_not_a_login(on_a_mac):
    """Live on a Mac: a bare connection to port 22, held open for 5 seconds, raised a HIGH "Someone logged in over SSH"."""
    enforcement.record_report(_report(_remote(sessions=[WAITING], events=[_news()])), now=NOW)
    assert _told() == [CONNECTED]
    enforcement.record_report(_report(_remote(sessions=[], events=[_news("remote-session-ended", ts=NOW + 9)])), now=NOW + 9)
    assert _told() == [("remote-connection-ended", "info", "The SSH connection from 192.168.64.1 closed; nobody signed in."), CONNECTED]
    notices = {alert.kind: alert.category for alert in network_notices.shield_alerts()}
    assert notices == {"remote-connection-new": "lifecycle", "remote-connection-ended": "lifecycle"}, "no notice unless asked for"


def test_a_slow_sign_in_is_reported_once_as_the_login_it_is(on_a_mac):
    """A person who types a password takes longer than the helper waits, and the helper announces a connection only once."""
    enforcement.record_report(_report(_remote(sessions=[WAITING], events=[_news()])), now=NOW)
    for later in (20, 50):
        enforcement.record_report(_report(_remote(sessions=[SESSION])), now=NOW + later)
    assert _told() == [LOGIN, CONNECTED]
    enforcement.record_report(_report(_remote(sessions=[], events=[_news("remote-session-ended", SESSION, NOW + 60)])), now=NOW + 60)
    assert _told() == [("remote-session-ended", "info", "The SSH session from 192.168.64.1 ended."), LOGIN, CONNECTED]


def test_a_slow_sign_in_that_ended_before_the_next_report_is_still_reported(on_a_mac):
    enforcement.record_report(_report(_remote(sessions=[WAITING], events=[_news()])), now=NOW)
    enforcement.record_report(_report(_remote(sessions=[], events=[_news("remote-session-ended", SESSION, NOW + 9)])), now=NOW + 9)
    assert [told[0] for told in _told()] == ["remote-session-ended", "remote-session-new", "remote-connection-new"]
    assert LOGIN in _told()


@pytest.mark.parametrize("session, sentence", [
    (SESSION, LOGIN[2]),   # signed in between the announcement and the report
    ({**WAITING, "processes": [*SSHD, {"pid": 816, "name": "sh", "path": "/bin/sh"}]}, "Someone logged in over SSH from 192.168.64.1."),
    ({**WAITING, "id": "screen-sharing-812-192.168.64.1-52344", "how": "screen-sharing"}, "Someone logged in over Screen Sharing from 192.168.64.1."),
])
def test_a_login_the_helper_could_not_name_is_never_called_a_bare_connection(on_a_mac, session, sentence):
    """A program running under sshd proves a sign-in when the login line was not read (root's has no name either)."""
    enforcement.record_report(_report(_remote(sessions=[session], events=[_news(session={**session, "user": "", "method": ""})])), now=NOW)
    assert _told() == [("remote-session-new", "high", sentence)]


def test_where_the_helper_reads_logins_every_new_session_stays_one(monkeypatch):
    monkeypatch.setattr(remote_access.platform, "NEWS_BEFORE_SIGN_IN", linux.NEWS_BEFORE_SIGN_IN)
    enforcement.record_report(_report(_remote(sessions=[WAITING], events=[_news()])), now=NOW)
    assert _told() == [("remote-session-new", "high", "Someone logged in over SSH from 192.168.64.1.")]
