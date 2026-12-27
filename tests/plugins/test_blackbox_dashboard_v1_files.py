"""The File Shield page on v1 (engine SDK A2, design §19; DEC-298), on the real dashboard app with File Shield's real
endpoints, the real approvals judge and the real store. Contracts:

* every File Shield route is the OWNER's: an agent is refused each one (the protected list maps what the person
  values most; refusals and changes name their paths);
* ``protected`` lists the person's items, then the built-in ones; ``protect`` adds one at once and answers the list; a
  path File Shield will not protect is refused 400 with its own words; each row says in words how it is enforced
  (``enforcement``), and ``enforced`` is True only for a row Audit mode refuses too — the person's own, and only while
  File Shield is in force (BB-410: off, an own row reads not protected);
* ``protected/remove`` turns protection down: held 428 for the person (the item stays protected), then applied once
  after the person's confirmation;
* ``refusals`` maps File Shield's rows, hands it the agent-instance resolver (KI-588) and keeps its 200 cap;
* ``changes`` reads on from a cursor, answers where to read on even when nothing changed, and refuses a bad cursor;
* ``sandbox`` is the shield's sandbox view (through its sync, as the page's read always was); ``sandbox/open``
  answers the shield's sentence, and its "not now" (an editor not installed) is ``invalid_request`` with its words.

``sandbox.sync`` is faked: it writes launchers and shell startup files. The settings writes are real (a temp home).
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

ROUTES = (("GET", "/api/v1/shields/file-shield/protected", None),
          ("POST", "/api/v1/shields/file-shield/protected", {"path": "~/Documents/Taxes"}),
          ("POST", "/api/v1/shields/file-shield/protected/remove", {"path": "~/Documents/Taxes"}),
          ("GET", "/api/v1/shields/file-shield/refusals", None),
          ("GET", "/api/v1/shields/file-shield/changes", None),
          ("GET", "/api/v1/shields/file-shield/sandbox", None),
          ("POST", "/api/v1/shields/file-shield/sandbox/open", {"app": "cursor"}))
SANDBOX = {"unavailable": "", "layers": [{"layer": "landlock", "enforced": "yes", "note": "the kernel enforces it"}],
           "profile": "/home/me/.blackbox/sandbox.sb", "on_path": True, "restart_note": "restart it after a change",
           "agents": [{"id": "codex", "name": "Codex", "commands": ["codex"], "sandboxed": True, "launcher": True,
                       "protection": "sandboxed", "protection_label": "sandboxed (kernel-enforced)",
                       "protection_note": "starts inside the sandbox"}],
           "coverage": [{"launch": "a terminal", "covered": True, "how": "~/.zshrc puts the launchers first"}],
           "apps": [{"id": "cursor", "name": "Cursor", "installed": False, "note": "opens inside the sandbox"}]}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    synced = []
    monkeypatch.setattr(load_blackbox("shields.files.sandbox"), "sync", lambda *_a: synced.append(1) or dict(SANDBOX))
    app.synced = synced
    return app


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _send(v1, method, path, body=None):
    headers = _owner(v1)
    return v1.client.get(path, headers=headers) if method == "GET" else v1.client.post(path, headers=headers, json=body)


def _items(v1):
    return [row["item"] for row in _send(v1, "GET", "/api/v1/shields/file-shield/protected").json()["items"]]


def _file_shield_on(v1):
    """Turn File Shield on. An own item is enforced only while the shield is in force (BB-410); these tests check the
    enforced-words contract, so they set the realistic state."""
    settings = load_blackbox("kernel.settings")
    assert settings._persist({"shields": {"file-shield": {"enabled": True}}})


def test_an_agent_is_refused_every_file_shield_route(v1):
    for method, path, body in ROUTES:
        as_agent(v1)
        answer = v1.client.get(path) if method == "GET" else v1.client.post(path, json=body)
        assert answer.status_code == 403, (path, answer.status_code)
    assert v1.synced == []


def test_protecting_applies_at_once_and_a_path_it_will_not_protect_keeps_its_words(v1):
    _file_shield_on(v1)
    before = _items(v1)
    added = _send(v1, "POST", "/api/v1/shields/file-shield/protected", {"path": "~/Documents/Taxes"})
    assert added.status_code == 200
    rows = added.json()["items"]
    assert rows[0] == {"item": "~/Documents/Taxes", "kind": "folder", "exists": False, "hits": 0, "built_in": False,
                       "enforced": True, "enforcement": OWN_WORDS}
    assert [row["item"] for row in rows[1:]] == before and all(row["built_in"] for row in rows[1:])
    refused = _send(v1, "POST", "/api/v1/shields/file-shield/protected", {"path": "/"})
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "invalid_request"
    assert "not the whole disk" in refused.json()["error"]["message"] and "/" not in _items(v1)[:1]


#: The words each kind of row is enforced by (File Shield's status card shows the same).
OWN_WORDS = "Refused in Audit and Block mode, by any route an agent's tools take"
DEFAULT_WORDS = "Refused in Block mode, flagged in Audit mode"


def test_each_row_says_how_it_is_enforced_in_words_and_whether_audit_mode_refuses_it(v1):
    """The contract review: ``enforced`` was a bool made from the built-in rows' words, so it read True for the rows
    Audit mode only flags and False for the person's own, which Audit mode refuses. Each row now carries the words it
    is enforced by (``enforcement``) and ``enforced`` says what its contract says: refused, not only flagged, in Audit
    mode."""
    _file_shield_on(v1)
    _send(v1, "POST", "/api/v1/shields/file-shield/protected", {"path": "~/Documents/Taxes"})
    rows = {row["item"]: row for row in _send(v1, "GET", "/api/v1/shields/file-shield/protected").json()["items"]}
    own, built_in = rows["~/Documents/Taxes"], next(row for row in rows.values() if row["built_in"])
    assert (own["enforced"], own["enforcement"]) == (True, OWN_WORDS)
    assert (built_in["enforced"], built_in["enforcement"]) == (False, DEFAULT_WORDS)


def test_stopping_protection_waits_for_the_person_then_applies_once(v1):
    approvals = load_blackbox("approvals")
    _send(v1, "POST", "/api/v1/shields/file-shield/protected", {"path": "~/Documents/Taxes"})
    remove = {"path": "~/Documents/Taxes"}
    held = _send(v1, "POST", "/api/v1/shields/file-shield/protected/remove", remove)
    assert held.status_code == 428 and "Taxes" in held.json()["approval"]["summary"]
    assert "~/Documents/Taxes" in _items(v1)   # still protected while it waits
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _send(v1, "POST", "/api/v1/shields/file-shield/protected/remove", remove)
    assert done.status_code == 200 and "~/Documents/Taxes" not in [row["item"] for row in done.json()["items"]]
    assert _send(v1, "POST", "/api/v1/shields/file-shield/protected/remove", remove).status_code == 404   # gone


def test_refusals_are_the_shields_rows_with_their_instance_and_its_cap(v1, monkeypatch):
    asked = []

    def hits(limit=50, owner_of=None):
        asked.append((limit, callable(owner_of)))
        return [{"ts": 10.0, "kind": "protected-read", "item": "~/.ssh", "path": "/Users/me/.ssh/id_ed25519",
                 "route": "read", "agent": "codex", "tool": "Read", "decision": "block", "instance": "codex:1",
                 "sub_agent": ""}]

    monkeypatch.setattr(load_blackbox("shields.files.events"), "hits", hits)
    answer = _send(v1, "GET", "/api/v1/shields/file-shield/refusals?limit=5000").json()
    assert answer["items"] == [{"at": 10.0, "kind": "protected-read", "item": "~/.ssh",
                                "path": "/Users/me/.ssh/id_ed25519", "route": "read", "agent": "codex", "tool": "Read",
                                "decision": "block", "instance": "codex:1", "sub_agent": ""}]
    assert asked == [(200, True)]   # the shield's cap, and the agent-instance resolver handed in
    assert _send(v1, "GET", "/api/v1/shields/file-shield/refusals?limit=many").status_code == 400


def test_changes_read_on_from_a_cursor_and_say_where_to_read_on_when_nothing_changed(v1, monkeypatch):
    changes = load_blackbox("shields.files.changes")
    seen = []

    def since(seq):
        seen.append(seq)
        found = [changes.FileChange(seq=8, ts=2.0, path="/Users/me/Taxes/a.pdf", kind="modified",
                                    item="~/Documents/Taxes", scope="protected")] if seq < 8 else []
        return 8, found

    monkeypatch.setattr(changes, "since", since)
    first = _send(v1, "GET", "/api/v1/shields/file-shield/changes").json()
    assert first == {"items": [{"cursor": "8", "at": 2.0, "path": "/Users/me/Taxes/a.pdf", "kind": "modified",
                                "item": "~/Documents/Taxes", "scope": "protected", "program": ""}], "next_cursor": "8"}
    assert _send(v1, "GET", "/api/v1/shields/file-shield/changes?cursor=8").json() == {"items": [], "next_cursor": "8"}
    assert seen == [0, 8]
    assert _send(v1, "GET", "/api/v1/shields/file-shield/changes?cursor=x1").status_code == 400


def test_the_sandbox_is_the_shields_view_through_its_sync_and_opening_keeps_its_words(v1, monkeypatch):
    status = _send(v1, "GET", "/api/v1/shields/file-shield/sandbox").json()
    assert status["layers"] == SANDBOX["layers"] and status["agents"] == SANDBOX["agents"]
    assert (status["coverage"], status["apps"], status["on_path"]) == (SANDBOX["coverage"], SANDBOX["apps"], True)
    assert v1.synced == [1]   # the profile and launchers brought in step as it is read (LES-166)
    sandbox = load_blackbox("shields.files.sandbox")
    monkeypatch.setattr(sandbox, "open_app", lambda app: f"{app} opens inside the sandbox now")
    assert _send(v1, "POST", "/api/v1/shields/file-shield/sandbox/open", {"app": "cursor"}).json() == {
        "message": "cursor opens inside the sandbox now"}

    def not_installed(_app):
        raise LookupError("Cursor is not installed on this Mac.")

    monkeypatch.setattr(sandbox, "open_app", not_installed)
    refused = _send(v1, "POST", "/api/v1/shields/file-shield/sandbox/open", {"app": "cursor"})
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "invalid_request")
    assert refused.json()["error"]["message"] == "Cursor is not installed on this Mac."
