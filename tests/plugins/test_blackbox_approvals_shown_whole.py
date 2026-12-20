"""The person is asked about a change only when they can be shown every part of it, whole: the password
prompt and ``blackbox approve`` carry every reason, the most serious first, and a change whose reasons
do not fit is refused before anybody is asked (``approvals.system_prompt.fits``).
"""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import approvals, shields
from plugins.blackbox.approvals import approve_command, system_prompt
from plugins.blackbox.dashboard import server
from plugins.blackbox.dashboard.approval_routes import HELD_STATUS
from plugins.blackbox.kernel import session_token, settings

SIX = ("injection", "escalation", "dependency", "fileaccess", "skill", "secret")
EVERYTHING = {"categories": {name: {"enabled": False} for name in SIX}, "mode": "audit", "shields": {"file-shield": {"enabled": False}}}


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(approvals, "STORE", approvals.Approvals())
    assert settings.write_settings({"mode": "block", "shields": {"file-shield": {"enabled": True}}},
                                   validators=shields.settings_validators())["ok"]
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # no start-up: no background loops
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return client


def test_the_prompt_names_every_weakening_the_most_serious_first(dashboard, monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr(system_prompt, "_prompter", lambda: lambda text: asked.append(text) or system_prompt.REFUSED)
    held = dashboard.post("/api/settings", json=EVERYTHING)
    assert held.status_code == HELD_STATUS
    dashboard.post("/api/approvals/confirm", json={"id": held.json()["approval"]["id"]})
    [text] = asked
    assert len(held.json()["approval"]["reasons"]) == 8
    for reason in held.json()["approval"]["reasons"]:
        assert reason in text
    assert text.index("Audit mode") < text.index("Turn off File Shield") < text.index("detection")


def test_a_change_too_long_to_show_whole_is_refused_and_nobody_is_asked(dashboard):
    names = [f"~/{number}-{'x' * 300}" for number in range(4)]
    assert dashboard.post("/api/settings", json={"shields": {"file-shield": {"protected": names}}}).status_code == 200
    refused = dashboard.post("/api/settings", json={"mode": "audit", "shields": {"file-shield": {"protected": []}}})
    assert refused.status_code == 413 and "smaller parts" in refused.json()["errors"][0]
    assert approvals.STORE.waiting() == [] and settings.read_settings()["mode"] == "block"
    part = dashboard.post("/api/settings", json={"shields": {"file-shield": {"protected": names[:3]}}})
    assert part.status_code == HELD_STATUS, "the same change in smaller parts can be confirmed"


def test_no_prompt_shows_a_part_of_the_reasons(monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr(system_prompt, "_prompter", lambda: lambda text: asked.append(text) or system_prompt.CONFIRMED)
    too_long = ["Switch Blackbox to Audit mode", "x" * (system_prompt.MAX_REASONS_CHARS + 1)]
    assert system_prompt.ask(too_long) == system_prompt.REFUSED and asked == []
    with pytest.raises(ValueError):
        system_prompt.prompt_text(too_long)


def test_approve_shows_a_long_reason_whole_and_never_a_part(monkeypatch):
    class Tty(io.StringIO):
        def readline(self, *_args) -> str:
            return "n\n"
    whole, too_long = "y" * 900, "x" * (system_prompt.MAX_REASONS_CHARS + 1)
    monkeypatch.setattr(session_token, "read", lambda: "token")
    monkeypatch.setattr(approve_command, "_call", lambda *_a, **_k: {"waiting": [
        {"id": "a" * 24, "reasons": [too_long]}, {"id": "b" * 24, "reasons": [whole]}]})
    tty = Tty()
    assert approve_command.approve("http://127.0.0.1:9", tty, run=lambda *_a: 1) == 1
    shown = tty.getvalue()
    assert whole in shown and "xxx" not in shown and shown.count("Approve this change?") == 1
