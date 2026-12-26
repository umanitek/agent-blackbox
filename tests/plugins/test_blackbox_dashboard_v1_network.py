"""The Network Shield page on v1 (engine SDK A4, design §20; DEC-298), on the real dashboard app, through Network
Shield's real endpoint dispatch and its real judges of what turns protection down. Contracts:

* every Network Shield route is the OWNER's: an agent is refused each one (users, keys, addresses and programs are the
  person's);
* each read is the shield's endpoint read into its record, keeping what the page and the companion app's screens show
  and nothing else (never a key's public text);
* while Network Shield is off its live reads answer ``invalid_request`` with the shield's own words (409);
* the writes that turn protection down — approving a key, unblocking an address, accepting a list's new size — are held
  for the person (428) and reach the shield only after the person's confirmation, once; the others apply at once, with
  exactly the body the page sends;
* a freeze is lifted with the organisation's code or the person's own yes; lifting one in force waits for the person;
* the owner freezes the machine at once, always at the trusted level (the person can lift it themselves, so no release
  code is needed): an agent, an unidentified caller and an owner whose ancestry could not be read are refused, and
  nothing reaches the shield (the founder's change: freeze is in the SDK for the owner only).

The shield's data sources are faked (``_v1_network``: the real machine's network, SSH and lists are never read); the
dispatch, the approvals judge and the store are real (a temp home).
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program
from _v1_network import FREEZE, LISTS, REMOTE, SSH_VIEW, network_v1

BASE = "/api/v1/shields/network-shield/"
ROUTES = (("GET", "system", None), ("GET", "traffic", None), ("GET", "ssh", None), ("GET", "freeze", None),
          ("GET", "lists", None), ("GET", "remote", None),
          ("POST", "ssh/settings", {"level": "strict"}), ("POST", "ssh/keys/approve", {"fingerprint": "SHA256:x"}),
          ("POST", "ssh/keys/unapprove", {"fingerprint": "SHA256:x"}),
          ("POST", "ssh/keys/remove", {"user": "me", "fingerprint": "SHA256:x"}), ("POST", "freeze/lift", {"by": "local"}),
          ("POST", "freeze", {}),
          ("POST", "lists/accept-size", {"list": "urlhaus"}), ("POST", "remote/settings", {"lock": True}),
          ("POST", "remote/unblock", {"ip": "203.0.113.9"}))


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return network_v1(tmp_path, monkeypatch)


def _send(v1, method, path, body=None):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    return v1.client.get(BASE + path, headers=headers) if method == "GET" else v1.client.post(BASE + path, headers=headers,
                                                                                            json=body)


def test_an_agent_is_refused_every_network_shield_route(v1):
    for method, path, body in ROUTES:
        as_agent(v1)
        answer = v1.client.get(BASE + path) if method == "GET" else v1.client.post(BASE + path, json=body)
        assert answer.status_code == 403, (path, answer.status_code)
    assert v1.sent == []


def test_the_reads_keep_what_the_page_shows_and_nothing_else(v1):
    system = _send(v1, "GET", "system").json()   # the page's fields (the companion app's: ..._network_companion)
    assert {key: system[key] for key in ("taken_at", "cpu_percent", "memory_percent", "uptime_seconds")} == \
        {"taken_at": 5.0, "cpu_percent": 12.5, "memory_percent": 40.0, "uptime_seconds": 3600.0}
    assert [(disk["mount"], disk["percent"]) for disk in system["disks"]] == [("/", 61.0)]
    traffic = _send(v1, "GET", "traffic").json()
    assert {key: traffic[key] for key in ("taken_at", "available", "reason", "rate_in", "rate_out", "local_rate_in",
                                          "local_rate_out")} == {"taken_at": 6.0, "available": True, "reason": "",
                                                                 "rate_in": 100, "rate_out": 50, "local_rate_in": 7,
                                                                 "local_rate_out": 8}
    [app] = traffic["apps"]
    [connection] = app["connections"]
    assert (app["name"], app["agent"]) == ("node", "Codex") and {
        key: connection[key] for key in ("remote_ip", "remote_port", "direction", "local", "threat")} == {
        "remote_ip": "198.51.100.7", "remote_port": 443, "direction": "out", "local": False, "threat": "malware"}
    assert _send(v1, "GET", "lists").json() == {"items": LISTS, "next_cursor": None}
    remote = _send(v1, "GET", "remote").json()
    assert remote == {"watching": True, "lock": False, "lock_active": False, "brute_force": REMOTE["brute_force"],
                      "auto_block": {"in_force": True, "because": ""},
                      "blocked": [{"ip": "203.0.113.9", "reason": "failed logins", "until": 0.0}],
                      "failed_logins": [{"ip": "203.0.113.9", "count": 6, "users": ["root"], "last": 4.0}],
                      "sessions": [], "recent": [], "failed_timeline": [], "services": [], "apps": [], "tunnels": [],
                      "listed_kinds": REMOTE["listed_kinds"], "endable_kinds": REMOTE["endable_kinds"], "lock_error": ""}


def test_the_ssh_view_is_whole_but_carries_no_key_text(v1):
    ssh = _send(v1, "GET", "ssh").json()
    assert (ssh["enabled"], ssh["sessions"], ssh["keys_waiting"]) == (True, 1, 1)   # the counts v1 had, unchanged
    assert (ssh["level"], ssh["levels"], ssh["organisation"]) == ("strict", SSH_VIEW["levels"],
                                                                   {"name": "Acme", "level": None,
                                                                    "local_entries_allowed": True})
    assert ssh["keys"] == [{"user": "me", "fingerprint": "SHA256:k1", "key_type": "ed25519", "comment": "laptop",
                            "approved": False, "cert_authority": False, "file": "/Users/me/.ssh/authorized_keys"}]
    assert ssh["own_approvals"] == ["SHA256:mine"] and ssh["unreadable"] == SSH_VIEW["unreadable"]
    assert ssh["logins"] == [{"direction": "in", "remote_ip": "192.0.2.4", "user": "me", "program": "sshd",
                              "method": "publickey", "approved": None, "remote_port": 5000, "local_port": 22, "pid": 99,
                              "started": 1.0, "fingerprint": "SHA256:k1"}]
    assert ssh["recent"] == [{"at": 3.0, "text": "A key logged in", "kind": "login"}]
    assert ssh["freeze"] == {"frozen": True, "since": 9.0, "reason": "frozen by the person", "level": "trusted",
                             "organisation": "", "in_effect": True, "auto_release_at": None,
                             "agents_paused": False, "network": "", "detail": ""}
    assert ssh["refused"] == "" and ssh["control"] == {"supported": True, "error": "", "in_effect": True, "fresh": True}
    text = _send(v1, "GET", "ssh").text
    assert "AAAA" not in text   # never a key's public text (its file and a session's process: the owner's screens)


def test_while_the_shield_is_off_a_live_read_keeps_the_shields_words(v1, monkeypatch):
    api = load_blackbox("shields.network.api")
    monkeypatch.setitem(api.API.reads, "connections", api.connections)   # the real endpoint: it asks require_on
    monkeypatch.setattr(api, "require_on", lambda: (_ for _ in ()).throw(api.ShieldApiError(409, "Network Shield is off.")))
    answer = _send(v1, "GET", "traffic")
    assert answer.status_code == 409 and answer.json()["error"] == {**answer.json()["error"], "code": "invalid_request",
                                                                    "message": "Network Shield is off."}


@pytest.mark.parametrize(("path", "body", "name", "sent"), [
    ("ssh/keys/unapprove", {"fingerprint": "SHA256:k1"}, "ssh-key-unapprove", {"fingerprint": "SHA256:k1"}),
    ("ssh/keys/remove", {"user": "me", "fingerprint": "SHA256:k1"}, "ssh-key-remove",
     {"user": "me", "fingerprint": "SHA256:k1"}),
    ("ssh/settings", {"remove_unreadable": ["SHA256:old"]}, "ssh-settings", {"remove_unreadable": ["SHA256:old"]}),
    ("remote/settings", {"lock": True}, "remote-settings", {"lock": True}),
])
def test_a_write_that_does_not_turn_protection_down_applies_at_once_with_the_pages_body(v1, path, body, name, sent):
    answer = _send(v1, "POST", path, body)
    assert answer.status_code == 200, answer.text
    assert v1.sent == [(name, sent)]


def test_the_ssh_settings_write_is_told_which_connection_asked(v1, monkeypatch):
    """BB-234: without the connection the cut-off guard can not tell the asker's own SSH session from an intruder's on
    the same account, and refused every raise to strict while the intruder stayed in."""
    api = load_blackbox("shields.network.api")
    asked = []
    monkeypatch.setitem(api.API.writes, "ssh-settings", lambda context, body: asked.append(context.peer) or SSH_VIEW)
    answer = _send(v1, "POST", "ssh/settings", {"level": "strict"})
    assert answer.status_code == 200, answer.text
    [peer] = asked
    assert peer is not None and peer.port == 50000   # the test client's own end of the connection


@pytest.mark.parametrize(("path", "body", "name", "words"), [
    ("ssh/keys/approve", {"fingerprint": "SHA256:k1", "users": ["me"]}, "ssh-key-approve", "SHA256:k1"),
    ("remote/unblock", {"ip": "203.0.113.9"}, "unblock-address", "203.0.113.9"),
    ("lists/accept-size", {"list": "urlhaus"}, "list-accept-size", ""),
])
def test_a_write_that_turns_protection_down_waits_for_the_person_then_applies_once(v1, path, body, name, words):
    approvals = load_blackbox("approvals")
    held = _send(v1, "POST", path, body)
    assert held.status_code == 428, held.text
    assert words in held.json()["approval"]["summary"] and v1.sent == []   # nothing reached the shield yet
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _send(v1, "POST", path, body)
    assert done.status_code == 200, done.text
    assert [sent_name for sent_name, _ in v1.sent] == [name]


def test_a_freeze_is_lifted_by_code_or_the_persons_yes(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**{**FREEZE, "frozen": False}))
    lifted = _send(v1, "POST", "freeze/lift", {"by": "code", "release_code": "1234-5678"})
    assert lifted.status_code == 200 and lifted.json()["frozen"] is False
    assert v1.sent == [("unfreeze", {"by": "code", "release_code": "1234-5678"})]
    assert _send(v1, "POST", "freeze/lift", {"by": "timer"}).status_code == 400   # the helper's own, never a client's


def test_the_owner_freezes_the_machine_at_once_and_only_at_the_trusted_level(v1):
    frozen = _send(v1, "POST", "freeze", {"reason": "I saw a login I do not know", "auto_release_seconds": 3600})
    assert frozen.status_code == 200, frozen.text
    assert frozen.json() == {"frozen": True, "since": 9.0, "reason": "frozen by the person", "level": "trusted",
                             "organisation": "", "in_effect": True, "auto_release_at": None,
                             "agents_paused": False, "network": "", "detail": ""}
    assert v1.sent == [("freeze", {"level": "trusted", "reason": "I saw a login I do not know",
                                   "auto_release_seconds": 3600})]
    assert _send(v1, "POST", "freeze", {"level": "full"}).status_code == 400   # a full freeze is never a client's
    assert len(v1.sent) == 1


def test_an_unidentified_caller_or_an_unread_owner_is_refused_freeze(v1):
    as_plain_program(v1)
    assert v1.client.post(BASE + "freeze", json={}).status_code in (401, 403)          # no owner key: unidentified
    v1.caller["asker"] = v1.asker(pid=0, program="", signer="", agent="", read=False)   # who asked could not be read
    assert v1.client.post(BASE + "freeze", headers={"X-Blackbox-Token": v1.bearer}, json={}).status_code == 401
    assert v1.sent == []


def test_lifting_a_freeze_in_force_waits_for_the_person(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**FREEZE))
    held = _send(v1, "POST", "freeze/lift", {"by": "local"})
    assert held.status_code == 428 and "Unfreeze" in held.json()["approval"]["summary"] and v1.sent == []


def test_a_held_unfreeze_by_code_never_keeps_the_code_and_applies_with_it_once_confirmed(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    approvals = load_blackbox("approvals")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**FREEZE))
    body = {"by": "code", "release_code": "8217-5530"}
    held = _send(v1, "POST", "freeze/lift", body)
    assert held.status_code == 428 and v1.sent == []
    changes = load_blackbox("engine.changes")
    # WHY a digest check: the store keeps each held body's plain SHA-256, and a short code is guessed back from it
    with_code = approvals.store.body_digest(changes.canonical_body(body))
    assert with_code not in {held.body_sha256 for held in approvals.STORE._held.values()}
    other = _send(v1, "POST", "freeze/lift", {"by": "code", "release_code": "0000-0001"})
    assert other.json()["approval"]["id"] == held.json()["approval"]["id"]   # what is kept does not depend on the code
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _send(v1, "POST", "freeze/lift", body).status_code == 200
    assert v1.sent == [("unfreeze", body)]


def test_the_organisations_signed_release_reaches_the_shield_whole(v1, monkeypatch):
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**{**FREEZE, "frozen": False}))
    release = {"by": "organisation", "signature_hex": "ab" * 64, "command_id": "c-1", "expires_at": 1767225600,
               "machine_id": "m-1"}
    assert _send(v1, "POST", "freeze/lift", release).status_code == 200
    assert v1.sent == [("unfreeze", release)]


def test_the_shields_own_unfreeze_endpoint_never_keeps_the_code_either(v1, monkeypatch):
    """The page's old endpoint goes through the dashboard's gate, not v1: the same rule holds there (one definition,
    the shield's ``ShieldApi.unbound``)."""
    freezing = load_blackbox("shields.network.ssh_access.freezing")
    approvals = load_blackbox("approvals")
    monkeypatch.setattr(freezing, "freeze_state", lambda *_a: freezing.FreezeState(**FREEZE))
    old = "/api/shields/network-shield/api/unfreeze"
    raw = b'{"by": "code", "release_code": "8217-5530"}'
    headers = {"X-Blackbox-Token": v1.token, "Content-Type": "application/json"}
    held = v1.client.post(old, content=raw, headers=headers)
    assert held.status_code == 428, held.text
    kept = {each.body_sha256 for each in approvals.STORE._held.values()}
    assert approvals.store.body_digest(raw) not in kept and v1.sent == []
    other = v1.client.post(old, content=b'{"by": "code", "release_code": "0000-0001"}', headers=headers)
    assert other.json()["approval"]["id"] == held.json()["approval"]["id"]
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert v1.client.post(old, content=raw, headers=headers).status_code == 200
    assert v1.sent == [("unfreeze", {"by": "code", "release_code": "8217-5530"})]
