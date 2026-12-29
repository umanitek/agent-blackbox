"""Network Shield's data, faked for the v1 tests of its page (``test_blackbox_dashboard_v1_network``,
``test_blackbox_dashboard_v1_network_page``): the real dashboard app on a temp home, with Network Shield's own read and
write tables answering these values (``monkeypatch.setitem``: the real machine's network, SSH and lists are never read)
and every write the shield received recorded in ``v1.sent``. The dispatch, the approvals judge and the store are real.

Usage::

    from _v1_network import network_v1, SSH_VIEW
    v1 = network_v1(tmp_path, monkeypatch)            # a fixture's body
"""

from __future__ import annotations

from _blackbox_loader import load_blackbox
from _v1_app import build_v1

SYSTEM = {"taken_at": 5.0, "cpu": {"percent": 12.5, "cores": [10, 15]}, "memory": {"percent": 40.0, "total": 8},
          "disks": [{"mount": "/", "percent": 61.0, "total": 100}], "uptime_seconds": 3600, "boot_time": 1.0}
CONNECTIONS = {"taken_at": 6.0, "available": True, "reason": "", "rate_in": 100, "rate_out": 50, "local_rate_in": 7,
               "local_rate_out": 8, "processes": [{"pid": 4242, "name": "node", "agent": "Codex", "cpu": 1.0,
                                                   "connections": [{"protocol": "tcp", "remote_ip": "198.51.100.7",
                                                                    "remote_port": 443, "local_port": 51000,
                                                                    "direction": "out", "local": False,
                                                                    "threat": "malware"}]}]}
FREEZE = {"frozen": True, "freeze_id": "f-1", "level": "trusted", "by": "local", "reason": "frozen by the person",
          "trigger": "", "since": 9.0, "auto_release_at": 0, "organisation": "", "in_effect": True}
SSH_VIEW = {"level": "strict", "effective_level": "strict", "levels": ["open", "watch", "strict", "maximum"],
            "organisation": {"name": "Acme", "level": None, "local_entries_allowed": True},
            "approved": [], "local": [{"fingerprint": "SHA256:mine", "public_key": "ssh-ed25519 AAAA"}], "problems": [],
            "unreadable": [{"shown": "an old entry", "why": "unreadable", "text": "SHA256:old"}],
            "inventory": {"keys": [{"user": "me", "fingerprint": "SHA256:k1", "key_type": "ed25519", "comment": "laptop",
                                    "file": "/Users/me/.ssh/authorized_keys", "cert_authority": False,
                                    "approved": False}],
                          "read_at": 1.0, "complete": True, "reason": ""},
            "sessions": [{"direction": "in", "user": "me", "remote_ip": "192.0.2.4", "remote_port": 5000,
                          "local_port": 22, "pid": 99, "started": 1.0, "method": "publickey", "fingerprint": "SHA256:k1",
                          "approved": None, "program": "sshd"}],
            "freeze": FREEZE, "control": {"supported": True, "error": "", "in_effect": True, "fresh": True},
            "refused": None, "events": [{"ts": 3.0, "text": "A key logged in", "kind": "login", "severity": "info"}]}
#: Why the shield did not take a list's newest download, in its own words (``blocklists.state``'s ``refused``).
REFUSED_REASON = "it held 2000 names, fewer than 2500"
LISTS = [{"id": "urlhaus", "name": "URLhaus", "names": 1200, "problem": "", "refused": REFUSED_REASON, "copy_date": "2026-12-20"}]
REMOTE = {"watching": True, "sessions": [], "lock": False, "brute_force": {"enabled": True, "failures": 5,
                                                                            "window_minutes": 10, "block_minutes": 60},
          "blocked": [{"ip": "203.0.113.9", "reason": "failed logins", "until": 0, "at": 2.0}],
          "auto_block": {"in_force": True, "because": ""},
          "listed_kinds": ["ssh", "tailscale-ssh", "screen-sharing", "remote-desktop", "smb", "remote-apple-events"],
          "endable_kinds": ["ssh", "screen-sharing", "remote-desktop"], "lock_active": False, "lock_error": "",
          "failed_logins": [{"ip": "203.0.113.9", "count": 6, "users": ["root"], "last": 4.0}]}
LOCK_ANSWER = {"lock": True, "brute_force": REMOTE["brute_force"], "blocked": []}


def network_v1(tmp_path, monkeypatch, reads=None):
    """The v1 app with Network Shield's tables faked; *reads* replaces some of the read answers by name."""
    app = build_v1(tmp_path, monkeypatch)
    api = load_blackbox("shields.network.api").API
    sent: list = []

    def writer(name, answer):
        def write(_context, body):
            sent.append((name, dict(body)))
            return answer
        return write

    answers = {"system": SYSTEM, "connections": CONNECTIONS, "ssh-access": SSH_VIEW, "freeze": FREEZE, "lists": LISTS,
               "remote-access": REMOTE, **(reads or {})}
    for name, answer in answers.items():
        monkeypatch.setitem(api.reads, name, lambda _context, _params, answer=answer: answer)
    for name, answer in (("ssh-settings", SSH_VIEW), ("ssh-key-approve", SSH_VIEW), ("ssh-key-unapprove", SSH_VIEW),
                         ("ssh-key-remove", {"requested": True}), ("unfreeze", {**FREEZE, "frozen": False}), ("freeze", FREEZE),
                         ("list-accept-size", LISTS), ("remote-settings", LOCK_ANSWER),
                         ("unblock-address", LOCK_ANSWER), ("block-address", LOCK_ANSWER),
                         ("end-session", {"requested": True, "session_id": ""})):
        monkeypatch.setitem(api.writes, name, writer(name, answer))
    app.sent = sent
    return app
