"""The File Shield page (``shields/files/page/files.html``) reads and changes through the engine's v1 API, whole
(engine SDK: the File Shield page's move; one page, one API). Drawn in Node (``files_page_render.mjs``) against the
REAL v1 answers of the dashboard app on a temp home (``_v1_app.build_v1``), with File Shield's sandbox sync, refusal
log and change feed faked as ``test_blackbox_dashboard_v1_files`` fakes them. Contracts:

* every live read the page asks is a v1 route; it never asks File Shield's own page endpoints
  (``/api/shields/file-shield/api/``);
* the protected list: the person's items with their buttons, the built-in ones "Protected by default · Refused in
  Block mode, flagged in Audit mode", and "File Shield is off" from the shield's own v1 status;
* protecting sends v1's change and says so; a path File Shield will not protect shows the engine's own words;
* stopping protection is held for the person (428): approvals.js's dialog confirms and the same change is sent again
  and applied once ("No longer protected"); kept on, the page says "Still protected.";
* refusals and changes are drawn from v1's records, whose time is ``at``;
* the sandbox panel, and opening an editor in it with its message or its refusal.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
PAGE = REPO / "plugins" / "blackbox" / "shields" / "files" / "page" / "files.html"
RENDER = Path(__file__).with_name("files_page_render.mjs")
NODE = shutil.which("node")
BASE = "/api/v1/shields/file-shield"
OLD_API = "/api/shields/file-shield/api/"
HOSTS = ["items", "add-note", "hits", "changes", "sandbox", "apps", "sandbox-note", "body"]
TAXES = "~/Documents/Taxes"
#: 2025-12-22 12:00 UTC: a refusal's and a change's time, drawn with its year.
AT = 1766404800.0
SANDBOX = {"unavailable": "", "layers": [{"layer": "landlock", "enforced": "yes", "note": "the kernel enforces it"}],
           "profile": "/home/me/.blackbox/sandbox.sb", "on_path": True, "restart_note": "restart it after a change",
           "agents": [{"id": "codex", "name": "Codex", "commands": ["codex"], "sandboxed": True, "launcher": True,
                       "protection": "sandboxed", "protection_note": "starts inside the sandbox"}],
           "coverage": [{"launch": "a terminal", "covered": True, "how": "~/.zshrc puts the launchers first"}],
           "apps": [{"id": "cursor", "name": "Cursor", "installed": True, "note": "opens inside the sandbox"}]}

pytestmark = pytest.mark.skipif(NODE is None, reason="node draws the page")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    monkeypatch.setattr(load_blackbox("shields.files.sandbox"), "sync", lambda *_a: dict(SANDBOX))
    monkeypatch.setattr(load_blackbox("shields.files.events"), "hits", lambda limit=50, owner_of=None: [
        {"ts": AT, "kind": "protected-read", "item": "~/.ssh", "path": "/Users/me/.ssh/id_ed25519", "route": "read",
         "agent": "codex", "tool": "Read", "decision": "block", "instance": "codex:1", "sub_agent": ""}])
    changes = load_blackbox("shields.files.changes")
    monkeypatch.setattr(changes, "since", lambda seq: (8, [changes.FileChange(
        seq=8, ts=AT, path="/Users/me/Taxes/a.pdf", kind="modified", item=TAXES, scope="protected")] if seq < 8 else []))
    return app


def _send(v1, method, path, body=None):
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    answer = v1.client.get(path, headers=headers) if method == "GET" else v1.client.post(path, headers=headers, json=body)
    return answer.status_code, answer.json()


def _answers(v1, enabled=True) -> list:
    """The page's v1 reads, each answered by the real app; the shield's status switched on or off as asked (the temp
    home's own setting is whatever install left)."""
    found = []
    for read in ("/protected", "/refusals", "/changes", "/sandbox", ""):
        status, body = _send(v1, "GET", BASE + read)
        assert status == 200, (read, body)
        found.append([BASE + read, body])
    found[-1][1] = {**found[-1][1], "enabled": enabled}
    return found + [["content.json", {}], ["attacks.json", {}]]


def _render(tmp_path: Path, fixture: dict) -> dict:
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({"hosts": HOSTS, **fixture}), encoding="utf-8")
    done = subprocess.run([NODE, str(RENDER), str(PAGE), str(path)], capture_output=True, text=True, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    drawn = json.loads(done.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    assert not [url for url in drawn["gets"] + [name for name, _ in drawn["posts"]] if OLD_API in url]
    return drawn


def _text(drawn: dict, host: str) -> str:
    return "\n".join(drawn["hosts"][host])


def _said(drawn: dict, host: str) -> str:
    """The words a note element holds (its outline line without the tag and classes)."""
    [line] = drawn["hosts"][host]
    return line.split(" ", 1)[1] if " " in line else ""


def _with_taxes(v1) -> None:
    status, _ = _send(v1, "POST", BASE + "/protected", {"path": TAXES})
    assert status == 200


def test_the_page_reads_only_v1_and_draws_the_list_refusals_changes_and_sandbox(v1, tmp_path):
    _with_taxes(v1)
    drawn = _render(tmp_path, {"answers": _answers(v1)})
    live = [url for url in drawn["gets"] if url.split("?")[0] not in ("content.json", "attacks.json")]
    assert live and all(url.startswith("/api/v1/") for url in live), live
    assert BASE + "/refusals?limit=50" in drawn["gets"]
    items = _text(drawn, "items")
    assert TAXES in items and "Folder · not there yet · no agent has tried" in items and "button Stop protecting" in items
    assert "Protected by default · Refused in Block mode, flagged in Audit mode" in items
    hits = _text(drawn, "hits")
    assert "codex · read ~/.ssh" in hits and "span.tag.blocked" in hits and "2025" in hits and "Invalid" not in hits
    changes = _text(drawn, "changes")
    assert "modified /Users/me/Taxes/a.pdf" in changes and "2025" in changes and "Invalid" not in changes
    sandbox = _text(drawn, "sandbox")
    assert "Codex (codex)" in sandbox and "sandboxed" in sandbox and "starts inside the sandbox" in sandbox
    assert "✓ a terminal — ~/.zshrc puts the launchers first" in sandbox and "restart it after a change" in sandbox
    assert "button Open Cursor protected" in _text(drawn, "apps")


def test_with_the_shield_off_the_built_in_items_say_it_is_off(v1, tmp_path):
    items = _text(_render(tmp_path, {"answers": _answers(v1, enabled=False)}), "items")
    assert "File Shield is off. Still protected by default:" in items
    assert "Protected by default · Refused in Block mode, flagged in Audit mode" in items


#: The words an own item shows while File Shield is off (front.status.OWN_OFF, carried as its enforcement).
OWN_OFF = "Not protected while File Shield is off"


def test_with_the_shield_off_an_own_item_says_it_is_not_protected(v1, tmp_path):
    """BB-410: with the shield off, each of the person's own items shows its enforcement words (not "File · no agent
    has tried"), and the page says File Shield is off even though the list is not empty. The built-in items keep
    their default words."""
    _with_taxes(v1)   # the shield stays off (protecting adds to the list; it does not switch the shield on)
    items = _text(_render(tmp_path, {"answers": _answers(v1, enabled=False)}), "items")
    assert "File Shield is off" in items
    assert OWN_OFF in items and TAXES in items and "button Stop protecting" in items
    assert "no agent has tried" not in items   # the on-only operational line is gone while off
    assert "Protected by default · Refused in Block mode, flagged in Audit mode" in items   # built-ins unchanged


def test_adding_an_item_while_the_shield_is_off_says_it_is_not_protected_yet(v1, tmp_path):
    """BB-410: adding an item with the shield off says it was added but is not protected while File Shield is off,
    not "No AI agent may touch it now"."""
    added = _send(v1, "POST", BASE + "/protected", {"path": TAXES})
    assert added[0] == 200
    drawn = _render(tmp_path, {"answers": _answers(v1, enabled=False), "post": {BASE + "/protected": list(added)},
                               "type": [["add-path", TAXES]], "submit": ["add-form"]})
    assert drawn["posts"] == [[BASE + "/protected", {"path": TAXES}]]
    assert _said(drawn, "add-note") == "Added. It isn't protected while File Shield is off."


def test_protecting_sends_the_v1_change_and_a_refusal_shows_the_engines_words(v1, tmp_path):
    added = _send(v1, "POST", BASE + "/protected", {"path": TAXES})
    drawn = _render(tmp_path, {"answers": _answers(v1), "post": {BASE + "/protected": list(added)},
                               "type": [["add-path", TAXES]], "submit": ["add-form"]})
    assert drawn["posts"] == [[BASE + "/protected", {"path": TAXES}]]
    assert _said(drawn, "add-note") == "Protected. No AI agent may touch it now."
    refused = _send(v1, "POST", BASE + "/protected", {"path": "/"})
    assert refused[0] == 400
    drawn = _render(tmp_path, {"answers": _answers(v1), "post": {BASE + "/protected": list(refused)},
                               "type": [["add-path", "/"]], "submit": ["add-form"]})
    assert "not the whole disk" in _text(drawn, "add-note")


def test_stopping_protection_is_held_then_confirmed_and_sent_again_once(v1, tmp_path):
    _with_taxes(v1)
    answers = _answers(v1)
    held = _send(v1, "POST", BASE + "/protected/remove", {"path": TAXES})
    assert held[0] == 428
    assert load_blackbox("approvals").STORE.approve_confirmed(held[1]["approval"]["id"])
    done = _send(v1, "POST", BASE + "/protected/remove", {"path": TAXES})
    assert done[0] == 200
    drawn = _render(tmp_path, {"answers": answers, "post": {BASE + "/protected/remove": [list(held), list(done)]},
                               "clicks": [["items", "Stop protecting"], ["body", "Confirm with your password"]]})
    assert drawn["posts"] == [[BASE + "/protected/remove", {"path": TAXES}], ["confirm", {"id": held[1]["approval"]["id"]}],
                              [BASE + "/protected/remove", {"path": TAXES}]]
    assert _said(drawn, "add-note") == f"No longer protected: {TAXES}"


def test_stopping_protection_kept_on_says_still_protected(v1, tmp_path):
    _with_taxes(v1)
    answers = _answers(v1)
    held = _send(v1, "POST", BASE + "/protected/remove", {"path": TAXES})
    assert held[0] == 428
    drawn = _render(tmp_path, {"answers": answers, "post": {BASE + "/protected/remove": list(held)},
                               "clicks": [["items", "Stop protecting"], ["body", "Keep protection on"]]})
    assert drawn["posts"] == [[BASE + "/protected/remove", {"path": TAXES}]]
    assert _said(drawn, "add-note") == "Still protected."


def test_opening_an_editor_in_the_sandbox_shows_its_message_or_its_refusal(v1, tmp_path, monkeypatch):
    sandbox = load_blackbox("shields.files.sandbox")
    monkeypatch.setattr(sandbox, "open_app", lambda app: f"{app} opens inside the sandbox now")
    opened = _send(v1, "POST", BASE + "/sandbox/open", {"app": "cursor"})
    drawn = _render(tmp_path, {"answers": _answers(v1), "post": {BASE + "/sandbox/open": list(opened)},
                               "clicks": [["apps", "Open Cursor protected"]]})
    assert drawn["posts"] == [[BASE + "/sandbox/open", {"app": "cursor"}]]
    assert _said(drawn, "sandbox-note") == "cursor opens inside the sandbox now"

    def not_installed(_app):
        raise LookupError("Cursor is not installed on this Mac.")

    monkeypatch.setattr(sandbox, "open_app", not_installed)
    refused = _send(v1, "POST", BASE + "/sandbox/open", {"app": "cursor"})
    assert refused[0] == 409
    drawn = _render(tmp_path, {"answers": _answers(v1), "post": {BASE + "/sandbox/open": list(refused)},
                               "clicks": [["apps", "Open Cursor protected"]]})
    assert _said(drawn, "sandbox-note") == "Cursor is not installed on this Mac."
