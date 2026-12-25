"""What the companion app's Network Shield screens need from v1 that the page's first move left out (DEC-298: grow
the contract per screen first), on the real dashboard app through Network Shield's real dispatch and judges, with its
data sources faked (``_v1_network``). Contracts, batch 1:

* a freeze says when it lifts by itself (``auto_release_at``; None when it does not, or the machine is not frozen);
* remote access says whether its lock is in force NOW (``lock_active``, as the helper measured it: LES-166), beside
  the saved ``lock``;
* the remote-access settings take the automatic block's rules (failures, window and block minutes): a stricter rule
  applies at once with exactly the shield's body, a looser one waits for the person (Network Shield's own judge);
* every one of these routes stays the owner's (an agent is refused).

Batch 2, SSH access:

* the view lists the approvals in force (fingerprint, kind, users, label, origin; never the key's public text), when
  the keys were read (``keys_read_at``), and whether the organisation lets the person add their own entries;
* each key says which file holds it, each session its ports, its process, when it started and the key it used: the
  companion app's SSH cards show them today from the shield's own route, owner only (DEC-298: never a screen that
  shows less);
* approving a key takes the label the person gives it, sent to the shield as its own body.

Batch 3, remote access:

* the view carries the live sessions (who, how, the key, the ports, since when, and the processes in them: names and
  executable paths, never arguments), the recent remote-access alerts, the failed logins per minute, the remote
  services with their labels, and the remote-control apps and tunnels found running;
* the owner ends a session and blocks an address: each reaches the shield with exactly its own body and applies at
  once (both only protect more: Network Shield's judge holds neither); an unknown session is the shield's own 404;
  an agent is refused both and nothing reaches the shield.

Batch 4, system status and traffic, as the companion app's System and Traffic screens draw them:

* the machine's CPU per core, its load and core counts, memory in detail with swap, each disk's sizes, the disks'
  read and write rates, each network interface, how many processes run, and the battery (None without one);
* each app's process, bytes and rates (internet and loopback apart) and whether it is Blackbox's own; each
  connection's protocol, bytes and rates, and whether the Threat Firewall drops it or the helper cut it; how many
  connections reach a listed address.

Batch 5, the page's own blocks (two new owner reads):

* ``overview``: the protections in force, whether the shield blocks, whether the system protection helper is installed
  and an add-on is registered, the enforcer as the helper last reported it (each protection active only while wanted
  AND freshly reported, LES-166), the threat graph's state, the busiest refused names and the shield's alerts;
* ``blocks``: the latest refused names, newest first, at most ``limit``.

Batch 6, Exposure (owner read):

* what listens for connections (each with its program, process, the service it is, how risky, why, who signed it and
  since when), what starts by itself (its kind and that in words, its label, program, risk, why, signer and since
  when), and the tamper look (DNS servers and whether DNS Shield holds them, proxies, VPNs, the firewall, the guard);
  a machine whose helper has not reported says it is not watching, and an unchecked tamper look says so.

Batch 7, Posture (owner read and three changes):

* the posture view: whether it is watched and checked, when, its score (None with no check known), each check (id,
  title, status ok|warn|bad|unknown, why, the fix, the System Settings link, detail, weight), the fixes wanted and
  those the helper applied;
* asking for a fix applies at once; undoing a fix the person wanted waits for the person (Network Shield's judge);
  asking for a fresh look applies at once; switching the tamper guard on applies at once and off, while it is on,
  waits for the person; each reaches the shield with exactly its own body; an agent is refused each.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program
from _v1_network import CONNECTIONS, FREEZE, REMOTE, SSH_VIEW, network_v1

BASE = "/api/v1/shields/network-shield/"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return network_v1(tmp_path, monkeypatch, reads={"freeze": {**FREEZE, "auto_release_at": 1800000000.0},
                                                    "remote-access": {**REMOTE, "lock_active": True}})


def _send(v1, method, path, body=None):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    return v1.client.get(BASE + path, headers=headers) if method == "GET" else v1.client.post(BASE + path, headers=headers,
                                                                                            json=body)


def test_a_freeze_says_when_it_lifts_by_itself(v1):
    assert _send(v1, "GET", "freeze").json()["auto_release_at"] == 1800000000.0


def test_a_freeze_with_no_automatic_lift_says_none(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch)   # FREEZE: auto_release_at 0
    assert _send(v1, "GET", "freeze").json()["auto_release_at"] is None
    assert _send(v1, "GET", "ssh").json()["freeze"]["auto_release_at"] is None


def test_remote_access_says_whether_its_lock_is_in_force_now(v1):
    remote = _send(v1, "GET", "remote").json()
    assert (remote["lock"], remote["lock_active"]) == (False, True)


def test_a_stricter_automatic_block_applies_at_once_with_the_shields_body(v1):
    answer = _send(v1, "POST", "remote/settings", {"brute_force_failures": 3, "brute_force_window_minutes": 30,
                                                   "brute_force_block_minutes": 120})
    assert answer.status_code == 200, answer.text
    assert v1.sent == [("remote-settings", {"brute_force": {"failures": 3, "window_minutes": 30, "block_minutes": 120}})]


@pytest.mark.parametrize(("body", "words"), [({"brute_force_failures": 10}, "Allow more failed logins"),
                                             ({"brute_force_window_minutes": 5}, "shorter time"),
                                             ({"brute_force_block_minutes": 30}, "for less time")])
def test_a_looser_automatic_block_waits_for_the_person(v1, body, words):
    answer = _send(v1, "POST", "remote/settings", body)
    assert answer.status_code == 428, answer.text
    assert any(words in reason for reason in answer.json()["approval"]["reasons"]) and v1.sent == []


def test_an_agent_is_refused_the_new_fields_routes(v1):
    for method, path in (("GET", "freeze"), ("GET", "remote"), ("POST", "remote/settings")):
        as_agent(v1)
        answer = v1.client.get(BASE + path) if method == "GET" else v1.client.post(BASE + path,
                                                                                   json={"brute_force_failures": 3})
        assert answer.status_code == 403, path
    assert v1.sent == []


APPROVED = [{"fingerprint": "SHA256:mine", "kind": "key", "public_key": "ssh-ed25519 AAAA", "users": ["me"],
             "sources": [], "label": "my laptop", "origin": "local", "expires_at": 0, "locked": False},
            {"fingerprint": "SHA256:org", "kind": "authority", "public_key": "ssh-ed25519 BBBB", "users": [],
             "sources": [], "label": "Acme CA", "origin": "organisation", "expires_at": 0, "locked": True}]


@pytest.fixture()
def ssh_v1(tmp_path, monkeypatch):
    return network_v1(tmp_path, monkeypatch, reads={"ssh-access": {**SSH_VIEW, "approved": APPROVED}})


def test_the_ssh_view_lists_the_approvals_in_force_without_their_key_text(ssh_v1):
    ssh = _send(ssh_v1, "GET", "ssh")
    assert ssh.json()["approved"] == [
        {"fingerprint": "SHA256:mine", "kind": "key", "users": ["me"], "label": "my laptop", "origin": "local"},
        {"fingerprint": "SHA256:org", "kind": "authority", "users": [], "label": "Acme CA", "origin": "organisation"}]
    assert "AAAA" not in ssh.text and "BBBB" not in ssh.text


def test_the_ssh_view_says_when_the_keys_were_read_and_what_the_organisation_allows(ssh_v1):
    ssh = _send(ssh_v1, "GET", "ssh").json()
    assert ssh["keys_read_at"] == 1.0 and ssh["organisation"]["local_entries_allowed"] is True


def test_each_key_names_its_file_and_each_session_its_ports_process_start_and_key(ssh_v1):
    ssh = _send(ssh_v1, "GET", "ssh").json()
    assert ssh["keys"][0]["file"] == "/Users/me/.ssh/authorized_keys"
    login = ssh["logins"][0]
    assert (login["remote_port"], login["local_port"], login["pid"], login["started"], login["fingerprint"]) == \
        (5000, 22, 99, 1.0, "SHA256:k1")


def test_approving_a_key_takes_its_label(ssh_v1):
    body = {"fingerprint": "SHA256:k1", "users": ["me"], "label": "work laptop"}
    held = _send(ssh_v1, "POST", "ssh/keys/approve", body)
    assert held.status_code == 428 and ssh_v1.sent == []   # approving a key waits for the person, as before
    assert load_blackbox("approvals").STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _send(ssh_v1, "POST", "ssh/keys/approve", body).status_code == 200
    assert ssh_v1.sent == [("ssh-key-approve", {"fingerprint": "SHA256:k1", "users": ["me"], "label": "work laptop"})]


SESSION = {"id": "ssh-812-192.168.64.1-52344", "how": "ssh", "how_label": "SSH", "method": "publickey",
           "fingerprint": "SHA256:k1", "ca_fingerprint": "", "user": "admin", "remote_ip": "192.168.64.1",
           "remote_port": 52344, "local_port": 22, "pid": 812, "started": 100.0, "duration": 60,
           "who": {"ip": "192.168.64.1", "tailscale_name": "", "host": "laptop.local"},
           "processes": [{"pid": 813, "name": "zsh", "path": "/bin/zsh"}]}
REMOTE_FULL = {**REMOTE, "sessions": [SESSION],
               "recent": [{"kind": "remote-auth-failed", "ts": 7.0, "severity": "medium",
                           "text": "A login failed from 203.0.113.9", "remote_ip": "203.0.113.9"}],
               "failed_timeline": [0, 2, 1], "services": {"remote_login": True, "screen_sharing": False},
               "service_labels": {"remote_login": "Remote Login (SSH)", "screen_sharing": "Screen Sharing"},
               "apps": [{"id": "anydesk", "name": "AnyDesk", "kind": "app", "pids": [900], "active": True}],
               "tunnels": [{"id": "ssh-forward-901", "name": "SSH port forwarding", "kind": "tunnel", "pids": [901],
                            "active": True, "ports": [8080]}], "lock_active": False}


@pytest.fixture()
def remote_v1(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"remote-access": REMOTE_FULL})
    api = load_blackbox("shields.network.api").API

    def writer(name, answer):
        def write(_context, body):
            v1.sent.append((name, dict(body)))
            return answer
        return write
    monkeypatch.setitem(api.writes, "end-session", writer("end-session", {"requested": True,
                                                                          "session_id": SESSION["id"]}))
    monkeypatch.setitem(api.writes, "block-address", writer("block-address", {"lock": False, "brute_force": REMOTE["brute_force"],
                                                                               "blocked": [{"ip": "198.51.100.3", "reason": "blocked by you",
                                                                                            "until": 999.0}]}))
    return v1


def test_the_remote_view_carries_its_sessions_alerts_timeline_services_apps_and_tunnels(remote_v1):
    remote = _send(remote_v1, "GET", "remote").json()
    assert remote["sessions"] == [{
        "id": SESSION["id"], "how": "ssh", "how_label": "SSH", "method": "publickey", "fingerprint": "SHA256:k1",
        "user": "admin", "remote_ip": "192.168.64.1", "remote_port": 52344, "local_port": 22, "pid": 812,
        "started": 100.0, "duration": 60, "who": {"ip": "192.168.64.1", "tailscale_name": "", "host": "laptop.local"},
        "processes": [{"pid": 813, "name": "zsh", "path": "/bin/zsh"}]}]
    assert remote["recent"] == [{"kind": "remote-auth-failed", "at": 7.0, "severity": "medium",
                                 "text": "A login failed from 203.0.113.9", "remote_ip": "203.0.113.9"}]
    assert remote["failed_timeline"] == [0, 2, 1]
    assert remote["services"] == [{"id": "remote_login", "label": "Remote Login (SSH)", "on": True},
                                  {"id": "screen_sharing", "label": "Screen Sharing", "on": False}]
    assert remote["apps"] == [{"id": "anydesk", "name": "AnyDesk", "kind": "app", "pids": [900], "active": True,
                               "ports": []}]
    assert remote["tunnels"] == [{"id": "ssh-forward-901", "name": "SSH port forwarding", "kind": "tunnel",
                                  "pids": [901], "active": True, "ports": [8080]}]


def test_the_owner_ends_a_session_at_once_with_the_shields_body(remote_v1):
    answer = _send(remote_v1, "POST", "remote/sessions/end", {"session_id": SESSION["id"]})
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"requested": True, "session_id": SESSION["id"]}
    assert remote_v1.sent == [("end-session", {"session_id": SESSION["id"]})]


def test_an_unknown_session_is_the_shields_own_404(remote_v1, monkeypatch):
    api = load_blackbox("shields.network.api")
    monkeypatch.setitem(api.API.writes, "end-session", lambda _c, _b: (_ for _ in ()).throw(
        api.ShieldApiError(404, "That session has already ended.")))
    answer = _send(remote_v1, "POST", "remote/sessions/end", {"session_id": "ssh-1-192.0.2.1-1"})
    assert answer.status_code == 404 and answer.json()["error"]["message"] == "That session has already ended."


def test_the_owner_blocks_an_address_at_once_with_the_shields_body(remote_v1):
    answer = _send(remote_v1, "POST", "remote/block", {"ip": "198.51.100.3", "minutes": 120})
    assert answer.status_code == 200, answer.text
    assert answer.json()["blocked"][0]["ip"] == "198.51.100.3"
    assert remote_v1.sent == [("block-address", {"ip": "198.51.100.3", "minutes": 120})]


def test_an_agent_is_refused_ending_a_session_and_blocking_an_address(remote_v1):
    for path, body in (("remote/sessions/end", {"session_id": SESSION["id"]}), ("remote/block", {"ip": "198.51.100.3"})):
        as_agent(remote_v1)
        assert remote_v1.client.post(BASE + path, json=body).status_code == 403, path
    assert remote_v1.sent == []


SYSTEM_FULL = {"taken_at": 5.0, "cpu": {"percent": 12.5, "cores": [10.0, 15.0], "load": [1.5, 1.2, 1.0], "logical": 2,
                                        "physical": 1},
               "memory": {"total": 8, "available": 4, "used": 3, "percent": 40.0, "wired": 1, "active": 2, "inactive": 1,
                          "free": 1, "swap": {"total": 2, "used": 1, "percent": 50.0}},
               "disks": [{"mount": "/", "total": 100, "used": 61, "free": 39, "percent": 61.0}],
               "disk_io": {"read": 300, "write": 200},
               "interfaces": [{"name": "en0", "up": True, "speed_mbps": 1000, "loopback": False, "bytes_in": 9,
                               "bytes_out": 8, "packets_in": 7, "packets_out": 6, "errors": 1, "drops": 2, "rate_in": 50,
                               "rate_out": 40}],
               "uptime_seconds": 3600, "boot_time": 1.0, "processes": 321,
               "battery": {"percent": 80.0, "plugged": False, "seconds_left": 7200}}
TRAFFIC_FULL = {**CONNECTIONS, "threats": 1, "processes": [{
    "pid": 4242, "name": "node", "agent": "Codex", "blackbox": False, "bytes_in": 1000, "bytes_out": 500, "rate_in": 90,
    "rate_out": 45, "local_rate_in": 3, "local_rate_out": 2, "cpu": 1.0,
    "connections": [{"protocol": "tcp", "remote_ip": "198.51.100.7", "remote_port": 443, "local_port": 51000,
                     "direction": "out", "local": False, "threat": "malware", "bytes_in": 700, "bytes_out": 300,
                     "rate_in": 60, "rate_out": 30, "dropped": True, "cut": False}]}]}


def test_the_system_status_carries_what_the_system_screen_draws(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"system": SYSTEM_FULL})
    system = _send(v1, "GET", "system").json()
    assert (system["cpu_cores"], system["cpu_load"], system["cpu_logical"], system["cpu_physical"]) == \
        ([10.0, 15.0], [1.5, 1.2, 1.0], 2, 1)
    assert system["memory"] == {"total": 8, "available": 4, "used": 3, "wired": 1, "active": 2, "inactive": 1,
                                "free": 1, "swap_total": 2, "swap_used": 1, "swap_percent": 50.0}
    assert system["disks"] == [{"mount": "/", "percent": 61.0, "total": 100, "used": 61, "free": 39}]
    assert (system["disk_read_rate"], system["disk_write_rate"], system["processes"]) == (300, 200, 321)
    assert system["interfaces"] == [{"name": "en0", "up": True, "speed_mbps": 1000, "loopback": False, "bytes_in": 9,
                                     "bytes_out": 8, "packets_in": 7, "packets_out": 6, "errors": 1, "drops": 2,
                                     "rate_in": 50, "rate_out": 40}]
    assert system["battery"] == {"percent": 80.0, "plugged": False, "seconds_left": 7200}


def test_a_machine_with_no_battery_says_none(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"system": {**SYSTEM_FULL, "battery": None}})
    assert _send(v1, "GET", "system").json()["battery"] is None


def test_the_traffic_carries_each_apps_and_connections_bytes_rates_and_enforcement(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"connections": TRAFFIC_FULL})
    traffic = _send(v1, "GET", "traffic").json()
    assert traffic["threats"] == 1
    [app] = traffic["apps"]
    assert (app["pid"], app["blackbox"], app["bytes_in"], app["bytes_out"], app["rate_in"], app["rate_out"],
            app["local_rate_in"], app["local_rate_out"]) == (4242, False, 1000, 500, 90, 45, 3, 2)
    [connection] = app["connections"]
    assert (connection["protocol"], connection["bytes_in"], connection["bytes_out"], connection["rate_in"],
            connection["rate_out"], connection["dropped"], connection["cut"]) == ("tcp", 700, 300, 60, 30, True, False)


ENFORCER = {"installed": True, "running": True, "dns_active": True, "firewall_active": False, "cut_active": False,
            "ssh_lockdown_active": False, "remote_lock_active": False, "errors": {"firewall": "pf is off"},
            "auth": "key", "last_error": None, "pf_enabled": False, "resolver_ok": True, "cut_total": 2,
            "reported_at": 50.0, "queries": 900, "firewall_dropped": 3, "blocked_total": 12}
OVERVIEW = {"mode": {"enabled": True}, "protections": ["dns", "firewall"], "blocking": True, "helper": True,
            "addons": False, "enforcer": ENFORCER,
            "graph": {"ready": True, "reachable": True, "loading": False, "keeping_last_lists": False, "syncing": False,
                      "complete": True, "domains": 1200, "ips": 300},
            "top_blocked": [{"domain": "bad.example", "list": "verified", "count": 9, "last": 40.0}],
            "alerts": [{"kind": "remote-session-new", "ts": 30.0, "severity": "high", "text": "Someone logged in",
                        "remote_ip": "192.0.2.4"}]}
BLOCKS = {"recent": [{"domain": "bad.example", "list": "verified", "count": 1, "ts": 41.0},
                     {"domain": "ads.example", "list": "lists", "count": 2, "ts": 39.0}], "top": []}


@pytest.fixture()
def page_v1(tmp_path, monkeypatch):
    return network_v1(tmp_path, monkeypatch, reads={"overview": OVERVIEW, "blocks": BLOCKS})


def test_the_overview_carries_the_pages_enforcer_graph_busiest_names_alerts_and_add_ons(page_v1):
    overview = _send(page_v1, "GET", "overview").json()
    assert (overview["protections"], overview["blocking"], overview["helper"], overview["addons"]) == \
        (["dns", "firewall"], True, True, False)
    assert overview["enforcer"] == {"installed": True, "running": True, "dns_active": True, "firewall_active": False,
                                    "cut_active": False, "ssh_lockdown_active": False, "remote_lock_active": False,
                                    "errors": {"firewall": "pf is off"}, "pf_enabled": False, "resolver_ok": True,
                                    "cut_total": 2, "reported_at": 50.0, "queries": 900, "firewall_dropped": 3,
                                    "blocked_total": 12}
    assert overview["graph"] == {"ready": True, "reachable": True, "loading": False, "keeping_last_lists": False,
                                 "syncing": False, "complete": True, "domains": 1200, "ips": 300}
    assert overview["top_blocked"] == [{"domain": "bad.example", "list": "verified", "count": 9, "at": 40.0}]
    assert overview["alerts"] == [{"kind": "remote-session-new", "at": 30.0, "severity": "high",
                                   "text": "Someone logged in", "title": ""}]
    assert "mode" not in overview   # the shield's settings are shields.settings's, once


def test_the_recent_blocks_are_a_page_newest_first(page_v1):
    answer = _send(page_v1, "GET", "blocks?limit=1").json()
    assert answer == {"items": [{"domain": "bad.example", "list": "verified", "count": 1, "at": 41.0}],
                      "next_cursor": "1"}   # one of two: the page says more remain (the SDK's page gaps)


def test_an_agent_is_refused_the_overview_and_the_blocks(page_v1):
    for path in ("overview", "blocks"):
        as_agent(page_v1)
        assert page_v1.client.get(BASE + path).status_code == 403, path


SIGNED = {"kind": "developer_id", "signer": "Example Ltd", "team": "ABCD1234", "notarised": True, "bundle_id": "com.example.app",
          "app_name": "Example", "version": "1.0", "claimed": ""}
EXPOSURE = {"watching": True, "updated_at": 70.0,
            "listeners": [{"protocol": "tcp", "address": "0.0.0.0", "port": 8080, "program": "/Applications/Example.app",
                           "pid": 700, "since": 60.0, "service": "", "risk": "medium", "why": "Signed by Example Ltd.",
                           "signature": SIGNED, "first_seen": 61.0}],
            "startup": [{"kind": "launch-agent", "kind_name": "Launch agent", "id": "com.example.agent",
                         "label": "Example agent", "program": "/usr/local/bin/example", "risk": "high",
                         "why": "Runs on a schedule.", "signature": None, "added_at": None, "own": False}],
            "tamper": {"checked": True, "dns_shield": True, "dns_servers": ["127.0.0.1"], "dns_ok": True, "proxy": [],
                       "vpn_count": 1, "firewall": "on", "guard": False}}


def test_the_exposure_view_carries_listeners_startup_items_and_the_tamper_look(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"exposure": EXPOSURE})
    exposure = _send(v1, "GET", "exposure").json()
    assert (exposure["watching"], exposure["updated_at"]) == (True, 70.0)
    signer = {"kind": "developer_id", "signer": "Example Ltd", "team": "ABCD1234", "notarised": True,
              "bundle_id": "com.example.app", "app_name": "Example", "version": "1.0"}
    assert exposure["listeners"] == [{"protocol": "tcp", "address": "0.0.0.0", "port": 8080,
                                      "program": "/Applications/Example.app", "pid": 700, "service": "", "risk": "medium",
                                      "why": "Signed by Example Ltd.", "signature": signer, "first_seen": 61.0,
                                      "own": False, "claims_own": False}]
    assert exposure["startup"] == [{"kind": "launch-agent", "kind_name": "Launch agent", "id": "com.example.agent",
                                    "label": "Example agent", "program": "/usr/local/bin/example", "risk": "high",
                                    "why": "Runs on a schedule.", "signature": None, "added_at": None, "own": False,
                                    "claims_own": False}]
    assert exposure["tamper"] == {"checked": True, "dns_shield": True, "dns_servers": ["127.0.0.1"], "dns_ok": True,
                                  "proxy": [], "vpn_count": 1, "firewall": "on", "guard": False}


def test_an_unreported_machine_is_not_watching_and_an_unchecked_tamper_look_says_so(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"exposure": {"watching": False, "listeners": [], "startup": [],
                                                               "tamper": {"checked": False}}})
    exposure = _send(v1, "GET", "exposure").json()
    assert (exposure["watching"], exposure["updated_at"], exposure["listeners"]) == (False, None, [])
    assert exposure["tamper"] == {"checked": False, "dns_shield": None, "dns_servers": [], "dns_ok": None, "proxy": [],
                                  "vpn_count": 0, "firewall": "", "guard": None}


def test_an_agent_is_refused_the_exposure_view(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"exposure": EXPOSURE})
    as_agent(v1)
    assert v1.client.get(BASE + "exposure").status_code == 403


POSTURE = {"watching": True, "checked": True, "updated_at": 80.0, "score": 72,
           "checks": [{"id": "firewall", "title": "Firewall", "status": "bad", "why": "It is off.",
                       "fix": "firewall-on", "settings": "x-apple.systempreferences:com.apple.Network-Settings.extension",
                       "detail": "", "weight": 3}],
           "wanted": ["stealth-on"], "applied": ["stealth-on"]}


@pytest.fixture()
def posture_v1(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch, reads={"posture": POSTURE})
    api = load_blackbox("shields.network.api").API

    def writer(name, answer):
        def write(_context, body):
            v1.sent.append((name, dict(body)))
            return answer
        return write
    for name, answer in (("posture-fix", {"wanted": ["stealth-on", "firewall-on"]}), ("posture-refresh", {"refresh": 4}),
                         ("tamper-guard", {"on": False})):
        monkeypatch.setitem(api.writes, name, writer(name, answer))
    return v1


def test_the_posture_view_carries_its_score_checks_and_fixes(posture_v1):
    posture = _send(posture_v1, "GET", "posture").json()
    assert posture == {"watching": True, "checked": True, "updated_at": 80.0, "score": 72,
                       "checks": [{"id": "firewall", "title": "Firewall", "status": "bad", "why": "It is off.",
                                   "fix": "firewall-on",
                                   "settings": "x-apple.systempreferences:com.apple.Network-Settings.extension",
                                   "detail": "", "weight": 3}],
                       "wanted": ["stealth-on"], "applied": ["stealth-on"]}


def test_a_fix_and_a_fresh_look_apply_at_once_with_the_shields_body(posture_v1):
    fixed = _send(posture_v1, "POST", "posture/fix", {"fix": "firewall-on", "apply": True})
    assert fixed.status_code == 200 and fixed.json() == {"wanted": ["stealth-on", "firewall-on"]}
    refreshed = _send(posture_v1, "POST", "posture/refresh", {})
    assert refreshed.status_code == 200 and refreshed.json() == {"refresh": 4}
    assert posture_v1.sent == [("posture-fix", {"fix": "firewall-on", "apply": True}), ("posture-refresh", {})]


def test_undoing_a_wanted_fix_waits_for_the_person(posture_v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("shields.network.protect.posture_fix"), "wanted", lambda: ["stealth-on"])
    held = _send(posture_v1, "POST", "posture/fix", {"fix": "stealth-on", "apply": False})
    assert held.status_code == 428 and posture_v1.sent == []
    assert load_blackbox("approvals").STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _send(posture_v1, "POST", "posture/fix", {"fix": "stealth-on", "apply": False}).status_code == 200
    assert posture_v1.sent == [("posture-fix", {"fix": "stealth-on", "apply": False})]


def test_the_tamper_guard_goes_on_at_once_and_off_only_with_the_persons_yes(posture_v1, monkeypatch):
    assert _send(posture_v1, "POST", "tamper-guard", {"on": True}).status_code == 200
    monkeypatch.setattr(load_blackbox("shields.network.protect.tamper_guard"), "is_on", lambda: True)
    held = _send(posture_v1, "POST", "tamper-guard", {"on": False})
    assert held.status_code == 428
    assert posture_v1.sent == [("tamper-guard", {"on": True})]


def test_an_agent_is_refused_the_posture_view_and_its_changes(posture_v1):
    for method, path, body in (("GET", "posture", None), ("POST", "posture/fix", {"fix": "firewall-on", "apply": True}),
                               ("POST", "posture/refresh", {}), ("POST", "tamper-guard", {"on": True})):
        as_agent(posture_v1)
        answer = posture_v1.client.get(BASE + path) if method == "GET" else posture_v1.client.post(BASE + path, json=body)
        assert answer.status_code == 403, path
    assert posture_v1.sent == []


def test_one_malformed_helper_row_drops_that_row_never_the_whole_read(tmp_path, monkeypatch):
    """The review's Low: a number the helper or a shield sends that does not read (a text, a list) drops its row, and
    the rest of the answer stands; a single record's bad number reads as 0."""
    bad_listener = {**EXPOSURE["listeners"][0], "port": "eighty"}
    bad_check = {**POSTURE["checks"][0], "id": "stealth", "weight": "heavy"}
    bad_session = {**SESSION, "id": "ssh-1-192.0.2.9-1", "pid": ["812"]}
    bad_interface = {**SYSTEM_FULL["interfaces"][0], "name": "en1", "rate_in": "fast"}
    v1 = network_v1(tmp_path, monkeypatch, reads={
        "exposure": {**EXPOSURE, "listeners": [bad_listener, EXPOSURE["listeners"][0]]},
        "posture": {**POSTURE, "checks": [POSTURE["checks"][0], bad_check]},
        "remote-access": {**REMOTE_FULL, "sessions": [bad_session, SESSION]},
        "system": {**SYSTEM_FULL, "interfaces": [bad_interface, SYSTEM_FULL["interfaces"][0]], "processes": "many"}})
    exposure = _send(v1, "GET", "exposure")
    assert exposure.status_code == 200 and [row["port"] for row in exposure.json()["listeners"]] == [8080]
    assert [check["id"] for check in _send(v1, "GET", "posture").json()["checks"]] == ["firewall"]
    assert [session["id"] for session in _send(v1, "GET", "remote").json()["sessions"]] == [SESSION["id"]]
    system = _send(v1, "GET", "system").json()
    assert [row["name"] for row in system["interfaces"]] == ["en0"] and system["processes"] == 0


def test_a_time_that_is_a_list_or_an_object_drops_its_row_and_a_records_reads_none(tmp_path, monkeypatch):
    """The review's change: a time the helper sends as a list or an object (a session's start, an alert's time, a
    block's end, a failed login's last) drops that row, never the whole read; a single record's (when the keys were
    read) reads as not known."""
    remote = {**REMOTE_FULL,
              "sessions": [{**SESSION, "id": "ssh-1-192.0.2.9-1", "started": [100]}, SESSION],
              "recent": [{**REMOTE_FULL["recent"][0], "ts": {"at": 7}}, REMOTE_FULL["recent"][0]],
              "blocked": [{"ip": "192.0.2.8", "reason": "x", "until": [1]}, *REMOTE["blocked"]],
              "failed_logins": [{"ip": "192.0.2.8", "count": 1, "users": [], "last": {}}, *REMOTE["failed_logins"]]}
    ssh = {**SSH_VIEW, "inventory": {**SSH_VIEW["inventory"], "read_at": [1.0]},
           "sessions": [{**SSH_VIEW["sessions"][0], "started": {"t": 1}}]}
    v1 = network_v1(tmp_path, monkeypatch, reads={"remote-access": remote, "ssh-access": ssh,
                                                  "blocks": {"recent": [{"domain": "x.example", "list": "verified",
                                                                         "count": 1, "ts": [41]}], "top": []},
                                                  "posture": {**POSTURE, "score": float("nan"), "updated_at": float("inf")}})
    answer = _send(v1, "GET", "remote")
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert [row["id"] for row in body["sessions"]] == [SESSION["id"]] and len(body["recent"]) == 1
    assert [row["ip"] for row in body["blocked"]] == ["203.0.113.9"]
    assert [row["ip"] for row in body["failed_logins"]] == ["203.0.113.9"]
    ssh_answer = _send(v1, "GET", "ssh")
    assert ssh_answer.status_code == 200 and ssh_answer.json()["keys_read_at"] is None and ssh_answer.json()["logins"] == []
    assert _send(v1, "GET", "blocks").json()["items"] == []
    posture = _send(v1, "GET", "posture")   # json reads NaN and Infinity: a score that is one is not known
    assert posture.status_code == 200 and posture.json()["score"] is None and posture.json()["updated_at"] is None
