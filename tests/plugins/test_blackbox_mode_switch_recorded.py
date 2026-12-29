"""Switching between Audit and Block leaves an entry on the protection log (BB-357; plugins/blackbox/audit/protection_log.py).

A confirmed switch to Audit was in the approvals log only, and a switch to Block nowhere: the protection log could not
say in which mode a refusal, or the lack of one, happened. Every way Blackbox saves the mode adds one chained entry:
the new mode, who (``person``: they confirmed it; ``owner``: sent with the owner's key, nothing to confirm) and through
what. A save that switches nothing adds nothing, and a log that can not be written never undoes the switch.

Every entry is written by the product's own routes and read back from the log's file.
"""

from __future__ import annotations

import json

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

from plugins.blackbox import desktop
from plugins.blackbox.audit import protection_log
from plugins.blackbox.kernel.config import load_blackbox_config


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("BLACKBOX_MODE", raising=False)
    (tmp_path / "hermes").mkdir()
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    return build_v1(tmp_path, monkeypatch)


def _entries() -> list[dict]:
    path = protection_log._log()
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def _switches() -> list[tuple[str, str, str]]:
    return [(row["what"], row["agent"], row["via"]) for row in _entries() if row["kind"] == "mode"]


def _save(app, body: dict, confirm: bool = False) -> int:
    """The dashboard's own Save; *confirm*: the person then confirms the held change and the page sends it again."""
    def send():
        return app.client.post("/api/settings", headers={"X-Blackbox-Token": app.token}, json=body)
    answer = send()
    if confirm:
        assert answer.status_code == 428, answer.text
        assert load_blackbox("approvals").STORE.approve_confirmed(answer.json()["approval"]["id"])
        answer = send()
    return answer.status_code


def test_the_dashboards_switch_is_logged_with_who_and_how(app):
    assert _save(app, {"mode": "block"}) == 200
    assert _switches() == [("block", "owner", "dashboard")]
    assert _save(app, {"mode": "audit"}) == 428
    assert len(_entries()) == 1, "a held change switched nothing yet"
    assert _save(app, {"mode": "audit"}, confirm=True) == 200
    assert _switches()[1:] == [("audit", "person", "dashboard")]
    assert load_blackbox_config().mode == "audit" and protection_log.verify().state == "ok"


def test_one_save_that_switches_the_mode_and_stops_protecting_new_agents_writes_both(app):
    """Two records stand around the same save (BB-357, BB-288): neither may take the other's place."""
    assert _save(app, {"mode": "block", "auto_attach": True}) == 200
    assert _save(app, {"mode": "audit", "auto_attach": False}, confirm=True) == 200
    assert sorted((row["kind"], row["what"], row["agent"]) for row in _entries()[1:]) == [
        ("mode", "audit", "person"), ("setting", "new-agents-off", "person")]
    assert protection_log.verify().state == "ok"


def test_the_engines_switch_is_logged(app):
    as_plain_program(app)
    answer = app.client.post("/api/v1/settings", headers={"X-Blackbox-Token": app.bearer}, json={"mode": "block"})
    assert answer.status_code == 200, answer.text
    assert _switches() == [("block", "owner", "engine")]


def test_hermes_desktops_switch_to_block_is_logged(app):
    assert desktop.set_mode("block")["ok"]
    assert _switches() == [("block", "owner", "hermes-desktop")]


def test_a_save_that_switches_nothing_is_not_logged(app):
    assert _save(app, {"mode": "block"}) == 200
    assert _save(app, {"mode": "block", "block_severity": "high"}) == 200
    assert _save(app, {"block_severity": "info"}) == 200
    assert _save(app, {"mode": "sideways"}) == 400
    assert len(_entries()) == 1


def test_a_log_that_can_not_be_written_never_undoes_the_switch(app, monkeypatch, caplog):
    def busy(*_a, **_k):
        raise OSError("the protection log is busy")
    monkeypatch.setattr(load_blackbox("audit").protection_log, "append", busy)
    assert _save(app, {"mode": "block"}) == 200
    assert load_blackbox_config().mode == "block" and "could not enter the protection log" in caplog.text
