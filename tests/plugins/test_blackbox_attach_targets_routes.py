"""The dashboard's agent list and per-agent switch act only on agents this machine has (review 2026-11-26, MED).

- ``GET /api/attach-targets`` lists an agent the operator switched off (unticked, ``declined``), so
  it can be switched back on; it used to vanish from the list.
- ``POST /api/agents/protection`` refuses (400) a target that is not a discovered agent and writes
  nothing there; it used to copy the plugin and write a ``config.yaml`` into any folder named.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import approvals, attach
from plugins.blackbox.approvals import weakening
from plugins.blackbox.dashboard import server
from plugins.blackbox.dashboard.approval_routes import Gate


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A home with one Hermes install and one named profile; Blackbox's own folder apart."""
    home = tmp_path / "home"
    hermes = home / ".hermes"
    profile = hermes / "profiles" / "work"
    profile.mkdir(parents=True)
    (hermes / "config.yaml").write_text("plugins:\n  enabled: []\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # no startup: no background loops
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return client, profile, tmp_path


def test_a_switched_off_agent_stays_listed_to_switch_back_on(machine):
    client, profile, _ = machine
    attach.attach_hermes(profile)
    attach.detach_hermes(profile)
    rows = {row["target"]: row for row in client.get("/api/attach-targets").json()["targets"] if row.get("kind") == "hermes"}
    assert str(profile) in rows
    assert rows[str(profile)]["protected"] is False and rows[str(profile)]["declined"] is True


def test_a_folder_that_is_no_discovered_agent_is_refused_and_untouched(machine):
    client, _, tmp_path = machine
    stranger = tmp_path / "somewhere"
    stranger.mkdir()
    (stranger / "config.yaml").write_text("keep: me\n", encoding="utf-8")
    answer = client.post("/api/agents/protection", json={"targets": [{"kind": "hermes", "target": str(stranger), "enabled": True}]})
    assert answer.status_code == 400
    assert not (stranger / "plugins").exists()
    assert (stranger / "config.yaml").read_text(encoding="utf-8") == "keep: me\n"


def test_a_discovered_agent_named_another_way_is_switched_on(machine):
    client, profile, _ = machine
    spelled = str(profile) + "/"
    answer = client.post("/api/agents/protection", json={"targets": [{"kind": "hermes", "target": spelled, "enabled": True}]})
    assert answer.status_code == 200, answer.json()
    assert attach.is_attached("hermes", profile)


#: What is not a plain true or false. Every page sends ``!!checked`` or a literal, so none of these is a real button.
NOT_A_SWITCH = [0, 1, "", "false", "true", None, [], {}]


@pytest.mark.parametrize("enabled", [*NOT_A_SWITCH, "left out"], ids=repr)
def test_a_switch_that_is_not_true_or_false_is_refused_and_changes_nothing(machine, enabled):
    client, profile, _ = machine
    attach.attach_hermes(profile)
    target = {"kind": "hermes", "target": str(profile)} | ({} if enabled == "left out" else {"enabled": enabled})
    answer = client.post("/api/agents/protection", json={"targets": [target]})
    assert answer.status_code == 400 and answer.json()["ok"] is False and "true or false" in answer.json()["error"]
    assert attach.is_attached("hermes", profile)


def test_one_bad_row_stops_the_whole_change(machine):
    client, profile, _ = machine
    good = {"kind": "hermes", "target": str(profile), "enabled": True}
    for bad in ({**good, "enabled": 1}, "hermes", None):
        assert client.post("/api/agents/protection", json={"targets": [good, bad]}).status_code == 400
        assert not attach.is_attached("hermes", profile), "nothing is applied when a row can not be read"


def test_switching_off_still_waits_and_switching_on_applies(machine):
    client, profile, _ = machine
    row = {"kind": "hermes", "target": str(profile)}
    assert client.post("/api/agents/protection", json={"targets": [{**row, "enabled": True}]}).status_code == 200
    assert client.post("/api/agents/protection", json={"targets": [{**row, "enabled": False}]}).status_code == 428
    assert attach.is_attached("hermes", profile)


# -- the agent the person is shown is the agent that is switched -------------------------------------


@pytest.fixture
def two_agents(machine, monkeypatch):
    """Two protected profiles, ``work`` and ``main``, and ``between``: what runs at the one moment
    between the gate's answer and the route that applies the change."""
    _client, work, tmp_path = machine
    main = work.parent / "main"
    main.mkdir()
    for home in (work, main):
        attach.attach_hermes(home)
    between: list = []
    inner = Gate.__init__

    def build(self, app, *args, **kwargs):
        async def route(scope, receive, send):
            while scope.get("method") == "POST" and between:
                between.pop()()
            await app(scope, receive, send)
        inner(self, route, *args, **kwargs)
    monkeypatch.setattr(Gate, "__init__", build)
    monkeypatch.setattr(approvals, "STORE", approvals.Approvals())
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return SimpleNamespace(client=client, work=work, main=main, link=tmp_path / "link", between=between)


def _point(link: Path, target: Path) -> None:
    fresh = link.with_name("link.new")
    fresh.symlink_to(target)
    os.replace(fresh, link)


def _switch_off(client, target) -> object:
    return client.post("/api/agents/protection", json={"targets": [{"kind": "hermes", "target": str(target), "enabled": False}]})


def _yes() -> str:
    [held] = approvals.STORE.waiting()
    assert approvals.STORE.approve_confirmed(held.id)
    return held.reasons[0]


def test_the_question_names_the_folder_found_not_the_request_s_spelling(two_agents):
    _point(two_agents.link, two_agents.main)
    assert _switch_off(two_agents.client, two_agents.link).status_code == 428
    assert _yes() == f"Stop protecting {two_agents.main.resolve()}" + (
        "" if two_agents.main == two_agents.main.resolve() else f" (listed as {two_agents.main})")
    assert _switch_off(two_agents.client, two_agents.link).status_code == 200
    assert not attach.is_attached("hermes", two_agents.main) and attach.is_attached("hermes", two_agents.work)


def test_a_name_that_leads_elsewhere_after_the_yes_is_a_new_question(two_agents):
    _point(two_agents.link, two_agents.work)
    assert _switch_off(two_agents.client, two_agents.link).status_code == 428 and "work" in _yes()
    _point(two_agents.link, two_agents.main)
    again = _switch_off(two_agents.client, two_agents.link)
    assert again.status_code == 428 and "main" in again.json()["approval"]["reasons"][0]
    assert attach.is_attached("hermes", two_agents.main) and attach.is_attached("hermes", two_agents.work)


def test_the_route_switches_the_agent_that_was_judged(two_agents):
    _point(two_agents.link, two_agents.work)
    assert _switch_off(two_agents.client, two_agents.link).status_code == 428
    _yes()
    two_agents.between.append(lambda: _point(two_agents.link, two_agents.main))
    assert _switch_off(two_agents.client, two_agents.link).status_code == 200 and not two_agents.between
    assert attach.is_attached("hermes", two_agents.main) and not attach.is_attached("hermes", two_agents.work)


def test_a_folder_replaced_while_the_change_is_made_is_left_alone(two_agents):
    assert _switch_off(two_agents.client, two_agents.work).status_code == 428
    _yes()

    def replace() -> None:
        two_agents.work.rename(two_agents.work.with_name("moved"))
        two_agents.work.symlink_to(two_agents.main)
    two_agents.between.append(replace)
    answer = _switch_off(two_agents.client, two_agents.work)
    assert answer.status_code == 400 and "folder changed" in answer.json()["targets"][0]["error"]
    assert attach.is_attached("hermes", two_agents.main) and attach.is_attached("hermes", two_agents.work.with_name("moved"))


def test_a_listed_profile_that_is_a_link_is_shown_with_the_folder_it_is(two_agents):
    alias = two_agents.main.with_name("alias")
    alias.symlink_to(two_agents.main)
    words = weakening.judge("/api/agents/protection", {"targets": [{"kind": "hermes", "target": str(alias), "enabled": False}]}, weakening.Current()).reasons[0]
    assert str(two_agents.main.resolve()) in words


# -- the page sends every agent it lists; only the ones a save changes are asked about --------------


@pytest.fixture
def many(machine):
    """Twenty-five profiles Blackbox is off in, and ``rows`` as the page sends them (all unticked)."""
    client, work, _ = machine
    homes = [work, *(work.parent / f"profile-with-a-long-enough-name-{number:02}" for number in range(24))]
    for home in homes[1:]:
        home.mkdir()
    return SimpleNamespace(client=client, homes=homes,
                           rows=lambda *on: [{"kind": "hermes", "target": str(home), "enabled": home in on} for home in homes])


def _save(client, rows):
    return client.post("/api/agents/protection", json={"targets": rows})


def test_switching_one_agent_on_among_many_asks_nothing(many):
    answer = _save(many.client, many.rows(many.homes[3]))
    assert answer.status_code == 200, answer.json()
    assert [attach.is_attached("hermes", home) for home in many.homes] == [home == many.homes[3] for home in many.homes]
    assert not any(attach.is_declined("hermes", home) for home in many.homes), "an agent that was off already is left as it is"


def test_only_the_agent_that_is_protected_now_is_asked_about(many):
    on = many.homes[7]
    attach.attach_hermes(on)
    held = _save(many.client, many.rows())
    assert held.status_code == 428
    [reason] = held.json()["approval"]["reasons"]
    assert str(on.resolve()) in reason


def test_an_agent_whose_state_can_not_be_read_is_asked_about(many):
    (many.homes[2] / "config.yaml").write_text("plugins: [unclosed\n", encoding="utf-8")
    held = _save(many.client, many.rows())
    assert held.status_code == 428 and str(many.homes[2].resolve()) in held.json()["approval"]["reasons"][0]


def test_keeping_out_an_agent_that_would_be_protected_by_itself_is_asked_about(many):
    from plugins.blackbox.kernel import settings
    assert settings.write_settings({"auto_attach": True})["ok"]
    row = [{"kind": "hermes", "target": str(many.homes[5]), "enabled": False}]
    assert _save(many.client, row).status_code == 428
    attach.detach_hermes(many.homes[5])   # the person switched it off: it stays off, nothing more to ask
    assert _save(many.client, row).status_code == 200


def _function(source: str, name: str) -> str:
    """The text of one function of a page script (its closing brace at the same indent)."""
    lines = (Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / source).read_text(encoding="utf-8").splitlines()
    start = next(number for number, line in enumerate(lines) if line.lstrip().startswith(f"function {name}("))
    indent = lines[start][:len(lines[start]) - len(lines[start].lstrip())]
    return "\n".join(lines[start:lines.index(indent + "}", start) + 1])


@pytest.mark.skipif(shutil.which("node") is None, reason="node runs the page's functions")
# The dashboard's own attach modal reads v1's errors instead (test_blackbox_dashboard_attach_modal).
@pytest.mark.parametrize("source, name", [("dashboard/static/agent_coverage.js", "why"), ("desktop/plugin.js", "refusalWords")])
def test_each_page_says_why_a_save_was_refused(source, name):
    bodies = [{"errors": ["too long"]}, {"error": "not a switch"}, {"targets": [{"target": "/x", "ok": True}, {"target": "/y", "error": "its folder changed"}]}]
    script = ("const asList = v => (Array.isArray(v) ? v : []), asObject = v => (v && typeof v === 'object' ? v : {});\n"
              f"{_function(source, name)}\nconsole.log(JSON.stringify({json.dumps(bodies)}.map({name})));")
    said = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, check=True).stdout)
    assert all(words in text for words, text in zip(("too long", "not a switch", "its folder changed"), said))
