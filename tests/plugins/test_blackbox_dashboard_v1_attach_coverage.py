"""The agents screen's coverage bar through v1: the agents Blackbox does not protect, "protect every agent, now and
later", and the auto-attach switch (engine SDK M2; DEC-298).

The bar reads ``/api/agent-coverage`` and posts ``/api/agent-coverage/protect-all`` (``attach.coverage``), and the
switch is saved through ``/api/settings``; v1 had none of them. Contracts, on the real attach code over a fake home (a main Hermes home and one profile):
- ``agents.attach_coverage`` (owner only): ``auto_attach`` (None while the settings are not read, never "off"), each
  agent Blackbox does not protect that the person did NOT switch off, with its label, and the recent automatic
  protections;
- ``agents.protect_all``: saves ``auto_attach`` on and protects every agent found now (one switched off stays off),
  answering how many it protected and every error, never a silent half;
- ``settings``: carries ``auto_attach``; turning it on applies at once, turning it off waits for the person (it is a
  protecting switch).
Red on e8e14ac729.

The bar itself (dashboard/static/agent_coverage.js) reads these v1 operations through the page's v1 client, drawn in
Node by the page harness (tests/plugins/agent_views_render.mjs) from the real v1 answers: it lists each unprotected
agent, its "Protect" protects that agent by its v1 id (found by kind and folder in the agents list) and says so when
no agent matches, "Protect every agent, now and later" shows the errors of a half that failed, and nothing is offered
on a guess while ``auto_attach`` is not read yet. It reads nothing from ``/api/agent-coverage`` any more.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:  # older Hermes
    import yaml


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fake home: the main Hermes home (protected) and one profile (not), and the real v1 app."""
    home = tmp_path / "home"
    main = home / ".hermes"
    (main / "profiles" / "work").mkdir(parents=True)
    (main / "config.yaml").write_text(yaml.safe_dump({"plugins": {"enabled": []}}), encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setenv("HERMES_HOME", str(main))
    monkeypatch.delenv("BLACKBOX_AUTO_ATTACH", raising=False)
    v1 = build_v1(tmp_path, monkeypatch)
    load_blackbox("attach").attach_hermes(main)
    return v1, main


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def test_the_owner_reads_the_agents_blackbox_does_not_protect(machine):
    v1, _main = machine
    view = v1.client.get("/api/v1/agents/attach-coverage", headers=_owner(v1)).json()
    assert view["auto_attach"] is False
    assert [(agent["kind"], agent["label"]) for agent in view["unprotected"]] == [("hermes", "Hermes · work")]
    assert view["recent"] == []
    as_agent(v1)
    assert v1.client.get("/api/v1/agents/attach-coverage").status_code == 403


def test_protect_all_saves_the_yes_and_protects_every_agent_found_now(machine):
    v1, _main = machine
    answer = v1.client.post("/api/v1/agents/protect-all", headers=_owner(v1), json={})
    assert answer.status_code == 200, answer.text
    assert answer.json()["protected"] >= 1 and answer.json()["errors"] == []
    view = v1.client.get("/api/v1/agents/attach-coverage", headers=_owner(v1)).json()
    assert view["auto_attach"] is True and view["unprotected"] == []


def test_the_auto_attach_switch_turns_on_at_once_and_off_only_with_the_person(machine):
    v1, _main = machine
    assert v1.client.get("/api/v1/settings", headers=_owner(v1)).json()["auto_attach"] is False
    on = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"auto_attach": True})
    assert on.status_code == 200 and on.json()["auto_attach"] is True
    off = v1.client.post("/api/v1/settings", headers=_owner(v1), json={"auto_attach": False})
    assert off.status_code == 428, off.text   # held: protecting new agents is a protecting switch
    assert v1.client.get("/api/v1/settings", headers=_owner(v1)).json()["auto_attach"] is True


@pytest.mark.parametrize("path", ["/api/v1/settings", "/api/settings"])
def test_a_confirmed_off_is_written_on_the_protection_log_and_nothing_else_is(machine, path):
    """BB-288: the engine's change (``blackbox attach --no-auto``'s too) and the dashboard's own both leave an entry."""
    v1, _main = machine
    log = load_blackbox("audit.protection_log")
    approvals = load_blackbox("approvals")
    entries = lambda: [(row["kind"], row["what"], row["agent"]) for row in log._entries()]
    headers = _owner(v1)
    assert v1.client.post("/api/v1/settings", headers=headers, json={"auto_attach": True}).status_code == 200
    if path == "/api/settings":   # the page's own route takes the page's session
        headers = {"X-Blackbox-Token": v1.client.get("/api/session").json()["token"]}
    assert v1.client.post(path, headers=headers, json={"auto_attach": False}).status_code == 428
    assert entries() == []   # held is not off
    [held] = approvals.STORE.waiting()
    approvals.STORE.challenge(held.id)
    assert approvals.STORE.confirm_from_terminal(held.id, lambda *_proof: True)   # the person's yes
    off = v1.client.post(path, headers=headers, json={"auto_attach": False})
    assert off.status_code == 200, off.text
    assert entries() == [("setting", "new-agents-off", "person")] and log.verify().state == "ok"
    v1.client.post(path, headers=headers, json={"auto_attach": False})   # off already
    assert len(entries()) == 1


def test_protect_all_tries_every_agent_and_names_the_one_that_failed(machine, monkeypatch):
    """Review of d590ccfbdf: one agent whose attach raised made a plain-text 500 and the rest were skipped."""
    v1, _main = machine
    homes = load_blackbox("attach.hermes_homes")
    real = homes.attach_hermes

    def broken_for_the_profile(home, *, dry_run=False):
        if str(home).endswith("work"):
            raise OSError("its config is not writable")
        return real(home, dry_run=dry_run)
    monkeypatch.setattr(homes, "attach_hermes", broken_for_the_profile)
    answer = v1.client.post("/api/v1/agents/protect-all", headers=_owner(v1), json={})
    assert answer.status_code == 200, answer.text
    assert any("not writable" in error and "work" in error for error in answer.json()["errors"])
    assert answer.json()["protected"] >= 1   # the main home was still tried


def test_protect_all_refuses_a_field_it_does_not_take(machine):
    v1, _main = machine
    answer = v1.client.post("/api/v1/agents/protect-all", headers=_owner(v1), json={"auto_attach": False})
    assert answer.status_code == 400 and answer.json()["error"]["param"] == "auto_attach"


SCRIPT = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static" / "agent_coverage.js"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node draws the coverage bar")


def _bar(answers, tmp_path, clicks=()):
    """The bar drawn in Node from *answers* ([[path prefix, JSON answer], ...]) after *clicks* (button texts)."""
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({"scripts": [str(SCRIPT)], "answers": answers, "clicks": list(clicks)}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    assert not any(path.startswith("/api/agent-coverage") or path.startswith("/api/agents/") for path in drawn["fetched"])
    return drawn


def _read(v1, path):
    answer = v1.client.get(path, headers=_owner(v1))
    assert answer.status_code == 200, answer.text
    return answer.json()


@needs_node
def test_the_bar_lists_the_unprotected_agent_and_protects_it_by_its_v1_id(machine, tmp_path):
    v1, main = machine
    coverage, agents = _read(v1, "/api/v1/agents/attach-coverage"), _read(v1, "/api/v1/agents")
    profile, = [row for row in agents["items"] if row["folder"] == str(main / "profiles" / "work")]
    protection = f"/api/v1/agents/{profile['id']}/protection"
    done = v1.client.post(protection, headers=_owner(v1), json={"on": True})
    assert done.status_code == 200, done.text
    answers = [["/api/v1/agents/attach-coverage", coverage], ["/api/v1/agents", agents], [protection, done.json()]]
    shown = "\n".join(_bar(answers, tmp_path)["coverage"])
    assert "1 agent on this machine is not protected." in shown and "Hermes · work" in shown
    assert "Protect every agent, now and later" in shown   # auto_attach is False: offered
    drawn = _bar(answers, tmp_path, clicks=["Protect"])
    assert drawn["posted"] == [[protection, {"on": True}]]
    assert not any("ac-error" in line for line in drawn["coverage"])


@needs_node
def test_a_protect_with_no_matching_agent_is_a_failure_and_nothing_is_posted(machine, tmp_path):
    v1, _main = machine
    coverage = _read(v1, "/api/v1/agents/attach-coverage")
    drawn = _bar([["/api/v1/agents/attach-coverage", coverage], ["/api/v1/agents", {"items": [], "next_cursor": None}]],
                 tmp_path, clicks=["Protect"])
    assert drawn["posted"] == []
    assert any("ac-error" in line and "no longer finds Hermes · work" in line for line in drawn["coverage"])


@needs_node
def test_protect_all_shows_the_errors_of_a_half_that_failed(machine, tmp_path):
    v1, _main = machine
    coverage = _read(v1, "/api/v1/agents/attach-coverage")
    half = {"protected": 1, "errors": ["Hermes · work: its config is not writable"]}
    drawn = _bar([["/api/v1/agents/attach-coverage", coverage], ["/api/v1/agents/protect-all", half]], tmp_path,
                 clicks=["Protect every agent, now and later"])
    assert drawn["posted"] == [["/api/v1/agents/protect-all", {}]]
    assert any("ac-error" in line and "its config is not writable" in line for line in drawn["coverage"])


@needs_node
def test_nothing_is_offered_on_a_guess_while_auto_attach_is_not_read(machine, tmp_path):
    v1, _main = machine
    unread = {**_read(v1, "/api/v1/agents/attach-coverage"), "auto_attach": None}
    shown = "\n".join(_bar([["/api/v1/agents/attach-coverage", unread]], tmp_path)["coverage"])
    assert "Hermes · work" in shown and "Protect every agent, now and later" not in shown
