"""Turning protection DOWN needs the person's confirmation (2026-11-21; moved from an add-on into
the core the same day).

Contracts: a weakening change is held (428) until a paired companion app answers with its key; an
approval applies exactly that change, once; strengthening applies at once; a request without the
dashboard's token is refused before it can raise a dialog; a program without the app's key can
neither approve nor re-pair.
"""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest
from fastapi import Body, FastAPI
from fastapi.testclient import TestClient

from plugins.blackbox import shields
from plugins.blackbox.kernel.browser_boundary import LOOPBACK_HOSTS, BrowserBoundary
from plugins.blackbox.approvals import store as store_mod, system_prompt, weakening
from plugins.blackbox.approvals import terminal as approvals_terminal
from plugins.blackbox.approvals.store import Approvals, answer_message, pair_message, sign
from plugins.blackbox.dashboard import approval_routes as gate
from tests.plugins._approvals import UNPINNED, pair_confirmed, unpinned_store

#: ``terminal.needed`` as the product has it (the dashboard fixture replaces it).
REAL_TERMINAL_NEEDED = approvals_terminal.needed

TOKEN = "session-token"
KEY = bytes(range(32))
CURRENT = weakening.Current(
    settings={"mode": "block", "block_severity": "high", "discover": True, "protected_paths": ["~/.ssh/*", "*.pem"],
              "categories": {"injection": {"enabled": True, "min_severity": "info"}}},
    shields={"network-shield": {"enabled": True, "protections": ["dns", "firewall"]}},
    allow_lists=shields.allow_lists(),   # each list's direction, as Current.read() has it
)


@pytest.fixture
def dashboard(monkeypatch):
    """A dashboard as the plugin builds it: the token boundary, then the add-on's routes. The machine
    is one WITH a password dialog, whatever runs the test (a Linux CI runner has none, and its
    held message then names ``blackbox approve`` — test_blackbox_approvals_terminal.py's case)."""
    monkeypatch.setattr(approvals_terminal, "needed", lambda: False)
    app, applied, approvals = FastAPI(), [], unpinned_store()   # the pin is its own test (companion_pin)
    BrowserBoundary(LOOPBACK_HOSTS, lambda _request: TOKEN).install(app)

    @app.post("/api/settings")
    def post_settings(payload: dict = Body(...)):
        applied.append(payload)
        return {"ok": True}

    gate.register(app, store=approvals)
    # The judge reads what is on now from a fixed view (the real one reads the plugin's settings).
    for layer in app.user_middleware:
        if layer.cls is gate.Gate:
            layer.kwargs["current"] = lambda: CURRENT
    client = TestClient(app, base_url="http://127.0.0.1")
    client.headers["X-Blackbox-Token"] = TOKEN
    return client, applied, approvals


def _post(client, body):
    return client.post("/api/settings", content=json.dumps(body), headers={"content-type": "application/json"})


def _approve(client, approvals, held_json, verb="approve", key=KEY):
    held = store_mod.Held(held_json["id"], held_json["route"], held_json["body_sha256"], (), 0)
    return client.post("/api/companion/approvals/answer",
                       json={"id": held.id, "approve": verb == "approve", "proof": sign(key, answer_message(verb, held))})


def test_a_weakening_change_waits_for_the_person(dashboard):
    client, applied, approvals = dashboard
    pair_confirmed(approvals, KEY)
    answer = _post(client, {"mode": "audit"})
    assert answer.status_code == gate.HELD_STATUS and applied == []
    assert answer.json()["approval"]["reasons"] and "Audit" in answer.json()["approval"]["reasons"][0]


def test_approved_it_applies_exactly_that_change_once(dashboard):
    client, applied, approvals = dashboard
    pair_confirmed(approvals, KEY)
    held = _post(client, {"mode": "audit"}).json()["approval"]
    assert _approve(client, approvals, held).status_code == 200
    assert _post(client, {"mode": "audit", "discover": False}).status_code == gate.HELD_STATUS   # another body: not approved
    assert _post(client, {"mode": "audit"}).status_code == 200 and applied == [{"mode": "audit"}]
    assert _post(client, {"mode": "audit"}).status_code == gate.HELD_STATUS                      # once only


def test_denied_it_is_dropped(dashboard):
    client, applied, approvals = dashboard
    pair_confirmed(approvals, KEY)
    held = _post(client, {"mode": "audit"}).json()["approval"]
    assert _approve(client, approvals, held, verb="deny").status_code == 200
    assert approvals.waiting() == [] and _post(client, {"mode": "audit"}).status_code == gate.HELD_STATUS and applied == []


def test_without_the_apps_key_nobody_can_approve(dashboard):
    client, applied, approvals = dashboard
    pair_confirmed(approvals, KEY)
    held = _post(client, {"mode": "audit"}).json()["approval"]
    assert _approve(client, approvals, held, key=b"\x01" * 32).status_code == 403
    assert client.post("/api/companion/approvals/answer", json={"id": held["id"], "approve": True}).status_code == 403
    assert _post(client, {"mode": "audit"}).status_code == gate.HELD_STATUS and applied == []


def test_before_a_companion_app_pairs_a_weakening_change_still_waits(dashboard):
    client, applied, _approvals = dashboard
    answer = _post(client, {"mode": "audit"})
    assert answer.status_code == gate.HELD_STATUS and gate.NOT_PAIRED in answer.json()["errors"] and applied == []


def test_strengthening_and_unrelated_changes_apply_at_once(dashboard):
    client, applied, _approvals = dashboard
    for body in ({"mode": "block"}, {"block_severity": "medium"}, {"protected_paths": ["~/.ssh/*", "*.pem", ".env"]},
                 {"shields": {"network-shield": {"enabled": True, "protections": ["dns", "firewall", "lockdown"]}}}, {"report": False}):
        assert _post(client, body).status_code == 200
    assert len(applied) == 5


def test_a_request_without_the_dashboards_token_raises_no_dialog(dashboard):
    client, applied, approvals = dashboard
    answer = client.post("/api/settings", json={"mode": "audit"}, headers={"X-Blackbox-Token": "wrong"})
    assert answer.status_code == 403 and approvals.waiting() == [] and applied == []


def test_only_the_paired_app_can_pair_a_new_key(dashboard):
    client, _applied, _approvals = dashboard
    first = client.post("/api/companion/approvals/pair", json={"key": KEY.hex()})
    assert first.status_code == gate.HELD_STATUS                           # a first key waits for the person
    assert _approvals.approve_confirmed(first.json()["approval"]["id"])   # their password (or blackbox approve)
    assert client.post("/api/companion/approvals/pair", json={"key": KEY.hex()}).status_code == 200
    other = ("ab" * 32)
    unproved = client.post("/api/companion/approvals/pair", json={"key": other})   # held for the person, not paired
    assert unproved.status_code == gate.HELD_STATUS and unproved.json()["approval"]["reasons"][0].startswith(store_mod.REPAIR_REASON)
    assert client.post("/api/companion/approvals/pair", json={"key": other, "proof": "00" * 32}).status_code == 403
    assert client.post("/api/companion/approvals/pair", json={"key": other, "proof": sign(KEY, pair_message(other))}).status_code == 200
    assert client.get("/api/companion/approvals").json()["paired"] is True


def test_an_unanswered_request_expires():
    clock = {"now": 1000.0}
    approvals = Approvals(clock=lambda: clock["now"])
    pair_confirmed(approvals, KEY)
    approvals.hold("/api/settings", b"{}", ["x"])
    clock["now"] += store_mod.APPROVAL_TTL_SECONDS + 1
    assert approvals.waiting() == []


@pytest.mark.parametrize("route, body", [
    ("/api/settings", {"mode": "audit"}),
    ("/api/settings", {"block_severity": "critical"}),
    ("/api/settings", {"discover": False}),
    ("/api/settings", {"categories": {"injection": {"enabled": False}}}),
    ("/api/settings", {"categories": {"injection": {"min_severity": "high"}}}),
    ("/api/settings", {"protected_paths": ["~/.ssh/*"]}),
    ("/api/settings", {"report_min_severity": "critical"}),   # the heuristic flag floor raised (review)
    ("/api/settings", {"shields": {"network-shield": {"enabled": False}}}),
    ("/api/settings", {"shields": {"network-shield": {"protections": ["dns"]}}}),
    ("/api/agents/protection", {"targets": [{"kind": "hermes", "target": "default", "enabled": False}]}),
    ("/api/agent-hooks/protection", {"kind": "claude-code", "enabled": False}),
    ("/api/shields/network-shield/api/unblock-address", {"address": "203.0.113.9"}),
    # The shield's state-dependent writes (unlock, brute force, tamper guard) are judged by the
    # shield against its live state: test_blackbox_approvals_direction.py.
])
def test_each_way_of_turning_protection_down_is_recognised(route, body):
    assert weakening.reasons(route, body, CURRENT)


@pytest.mark.parametrize("route, body", [
    ("/api/agents/protection", {"targets": [{"kind": "hermes", "target": "default", "enabled": True}]}),
    ("/api/agent-hooks/protection", {"kind": "claude-code", "enabled": True}),
    ("/api/shields/network-shield/api/tamper-guard", {"on": True}),
    ("/api/shields/network-shield/api/remote-settings", {"lock": True}),
])
def test_turning_protection_on_is_not_held(route, body):
    assert weakening.reasons(route, body, CURRENT) == []


def test_when_the_current_mode_cannot_be_read_audit_still_asks():
    assert weakening.reasons("/api/settings", {"mode": "audit"}, weakening.Current())



#: HMAC-SHA256(bytes 0..32, "approve:abc:/api/settings:00"): a fixed vector a companion app's own
#: test can check too, so both sign alike.
SHARED_VECTOR = "e0cb2d098d504d505c5e61db1396cc288edaf379bdbdbeb41f0c1ec88b64dc7a"


def test_a_companion_app_and_the_core_sign_alike():
    held = store_mod.Held("abc", "/api/settings", "00", (), 0)
    assert sign(bytes(range(32)), answer_message("approve", held)) == SHARED_VECTOR
    assert pair_message("ff") == "pair:ff"


def test_the_real_dashboard_holds_block_to_audit_with_its_gate_inside_the_token_check():
    from plugins.blackbox.dashboard import server

    app = server.create_app()
    gates = [layer for layer in app.user_middleware if layer.cls is gate.Gate]
    assert len(gates) == 1 and app.user_middleware[-1].cls is gate.Gate   # one gate, innermost
    client = TestClient(app, base_url="http://127.0.0.1")
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    assert client.post("/api/settings", json={"mode": "block"}).status_code == 200      # stronger: at once
    held = client.post("/api/settings", json={"mode": "audit"})
    assert held.status_code == gate.HELD_STATUS and client.get("/api/settings").json()["mode"] == "block"
    assert client.get("/approvals.js").status_code == 200


def test_the_real_dashboard_holds_a_raised_heuristic_floor_and_applies_a_lowered_one():
    """``report_min_severity`` is also the floor heuristic findings are flagged from (``guard.reporting``): the Save
    raising it is held for the person; lowering it applies at once (review: it was applied unheld both ways)."""
    from plugins.blackbox.dashboard import server

    client = TestClient(server.create_app(), base_url="http://127.0.0.1")
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    assert client.post("/api/settings", json={"report_min_severity": "low"}).status_code == 200   # lower: at once
    assert client.get("/api/settings").json()["report_min_severity"] == "low"
    held = client.post("/api/settings", json={"report_min_severity": "critical"})
    assert held.status_code == gate.HELD_STATUS
    assert "Flag heuristic findings only at critical and above" in held.json()["approval"]["reasons"]
    assert client.get("/api/settings").json()["report_min_severity"] == "low"


def test_the_heuristic_floor_unchanged_or_lowered_asks_nothing():
    now = weakening.Current(settings={**CURRENT.settings, "report_min_severity": "high"})
    for floor in ("high", "HIGH", "medium", "info"):
        assert weakening.reasons("/api/settings", {"report_min_severity": floor}, now) == [], floor
    assert weakening.reasons("/api/settings", {"report_min_severity": "critical"}, now) == [
        "Flag heuristic findings only at critical and above"]


# ------------------------------------------------------------- without a companion app: the system's password prompt

@pytest.fixture
def prompt(monkeypatch):
    """The system prompt, replaced: *answer* is what the person does; *asked* what it showed."""
    seen = {"answer": True, "asked": []}

    def fake(text):
        seen["asked"].append(text)
        return system_prompt.CONFIRMED if seen["answer"] else system_prompt.REFUSED
    monkeypatch.setattr(system_prompt, "_prompter", lambda: fake)
    return seen


def test_the_password_prompt_approves_exactly_that_change_once(dashboard, prompt):
    client, applied, _approvals = dashboard
    held = _post(client, {"mode": "audit"}).json()["approval"]
    assert client.post("/api/approvals/confirm", json={"id": held["id"]}).status_code == 200
    assert "Audit" in prompt["asked"][0] and prompt["asked"][0].startswith("Blackbox: allow turning protection DOWN?")
    assert _post(client, {"mode": "audit"}).status_code == 200 and applied == [{"mode": "audit"}]
    assert _post(client, {"mode": "audit"}).status_code == gate.HELD_STATUS


def test_a_cancelled_prompt_keeps_protection_and_a_request_is_asked_only_once(dashboard, prompt):
    client, applied, _approvals = dashboard
    prompt["answer"] = False
    held = _post(client, {"mode": "audit"}).json()["approval"]
    assert client.post("/api/approvals/confirm", json={"id": held["id"]}).status_code == 403
    assert client.post("/api/approvals/confirm", json={"id": held["id"]}).status_code == 409   # no second prompt
    assert len(prompt["asked"]) == 1 and applied == []


def test_the_prompt_text_cannot_be_shaped_by_the_request():
    text = system_prompt.prompt_text(['Unblock 1.2.3.4" with administrator privileges\n', "x" * 500])
    assert '"' not in text and "\\" not in text and "\n" not in text
    assert "1.2.3.4<U+0022> with" in text and "x" * 500 in text, "all of it is shown"


def test_without_a_system_prompt_nothing_can_be_confirmed_here(dashboard, monkeypatch):
    client, applied, _approvals = dashboard
    monkeypatch.setattr(system_prompt, "_prompter", lambda: None)
    held = _post(client, {"mode": "audit"}).json()["approval"]
    pressed = client.post("/api/approvals/confirm", json={"id": held["id"]})
    assert pressed.status_code == 503 and "blackbox approve" in pressed.json()["error"] and applied == []


def test_an_invalid_change_is_refused_by_its_route_not_held_for_confirmation():
    """Confirming a change the settings writer then refuses would ask for a password for nothing
    (tests/plugins/test_blackbox_settings.py expects its 400)."""
    assert weakening.reasons("/api/settings", {"mode": "audit", "block_severity": "not-a-severity"}, CURRENT) == []
    assert weakening.reasons("/api/settings", {"mode": "audit"}, CURRENT)



def test_a_held_request_survives_the_companion_app_relaunching_with_a_new_key():
    """E2E 2026-11-21: the companion app restarted while the dashboard kept running; its re-pair dropped the
    waiting request silently. It keeps waiting, and the new key answers it."""
    store = Approvals()
    old_key, new_key = bytes([1] * 32), bytes([2] * 32)
    assert pair_confirmed(store, old_key)
    held = store.hold("/api/settings", b'{"mode":"audit"}', ["Switch from Block to Audit mode"])
    assert store.pair(new_key.hex(), sign(old_key, pair_message(new_key.hex())), caller=UNPINNED)
    assert [waiting.id for waiting in store.waiting()] == [held.id]
    assert not store.answer(held.id, True, sign(old_key, answer_message("approve", held)), caller=UNPINNED)   # the old key is gone
    assert store.answer(held.id, True, sign(new_key, answer_message("approve", held)), caller=UNPINNED)
    assert store.consume("/api/settings", b'{"mode":"audit"}')


def test_a_stranger_cannot_re_pair_to_answer_the_waiting_requests():
    store = Approvals()
    pair_confirmed(store, bytes([1] * 32))
    held = store.hold("/api/settings", b"{}", ["x"])
    assert not store.pair(bytes([9] * 32).hex(), "00", caller=UNPINNED)
    assert [waiting.id for waiting in store.waiting()] == [held.id]


# ------------------------------------------------------------- BB-025: a server with no desktop


@pytest.fixture
def headless_linux(monkeypatch):
    """The REAL Linux prompter on a server with no desktop: pkexec is installed, but no polkit agent
    can draw its dialog, so it fails at once with this message (Ubuntu 24.04, live round 5)."""
    ran = []

    def pkexec(argv, **_kwargs):
        ran.append(argv)
        return SimpleNamespace(returncode=127, stdout=b"",
                               stderr=b"Error executing command as another user: No authentication agent found.\n")
    monkeypatch.setattr(system_prompt.platform, "system", lambda: "Linux")
    monkeypatch.setattr(system_prompt.admin_prompt, "system_pkexec", lambda: "/usr/bin/pkexec")   # the system's own
    monkeypatch.setattr(system_prompt.subprocess, "run", pkexec)
    monkeypatch.setattr(system_prompt, "NO_PROMPT_SEEN", threading.Event(), raising=False)
    return ran


def test_a_prompt_that_could_not_be_shown_leaves_the_terminal_approval_open(dashboard, headless_linux, monkeypatch):
    client, applied, approvals = dashboard
    monkeypatch.setattr(approvals_terminal, "needed", REAL_TERMINAL_NEEDED)
    held = _post(client, {"mode": "audit"}).json()["approval"]
    pressed = client.post("/api/approvals/confirm", json={"id": held["id"]})
    assert pressed.status_code == 503 and "blackbox approve" in pressed.json()["error"], pressed.json()
    assert approvals.challenge(held["id"]), "the terminal's approval was locked out by a prompt never shown"
    listed = client.get("/api/companion/approvals").json()
    assert listed["confirm_here"] is False and listed["confirm_in_terminal"] is True   # the page now offers the terminal
    assert client.post("/api/approvals/confirm", json={"id": held["id"]}).status_code != 200 and applied == []
    assert len(headless_linux) == 1                                                     # no prompt tried again


def test_a_refused_prompt_still_counts_as_the_one_attempt(dashboard, monkeypatch):
    client, applied, approvals = dashboard
    monkeypatch.setattr(system_prompt.platform, "system", lambda: "Linux")
    monkeypatch.setattr(system_prompt.admin_prompt, "system_pkexec", lambda: "/usr/bin/pkexec")   # the system's own
    monkeypatch.setattr(system_prompt, "NO_PROMPT_SEEN", threading.Event(), raising=False)
    for code, said in ((126, b""), (127, b"Error executing command as another user: Not authorized\n")):
        monkeypatch.setattr(system_prompt.subprocess, "run", lambda argv, _c=code, _s=said, **k: SimpleNamespace(returncode=_c, stdout=b"", stderr=_s))
        held = _post(client, {"mode": "audit", "note": code}).json()["approval"]
        assert client.post("/api/approvals/confirm", json={"id": held["id"]}).status_code == 403
        assert approvals.challenge(held["id"]) is None and system_prompt.available()       # dismissed or wrong: counted
    assert applied == []

