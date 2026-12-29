"""The agents map behind "What Blackbox protects", read on v1 (a companion app's Agents screen on the engine SDK,
DEC-298).

The old read is ``GET /api/docs/agents`` (``dashboard.docs_routes.agent_registry.docs_section``): the platform map and
test registry of the coding agents (``agent_registry.json``) — per agent how it starts processes, where its profiles
live per OS, every config scope, launch mode and hook event, and per OS × launch mode × layer whether that was tested
(``status_label`` the words the page shows) — with what is installed here and the "newer than tested" notice, the
engine's own version and the prompt-text statement. Contracts:

* ``agents.map`` (``GET /api/v1/agents/map``) answers that registry whole as typed records: every agent in its order,
  every field of each row as the registry holds it (a layer's and a status's words as ``{id, words}`` terms);
* what is installed here and the version notice come from the same read the old route makes;
* it is the owner's: an agent is refused.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

MAP = "/api/v1/agents/map"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    versions = load_blackbox("agent_hooks.versions")
    monkeypatch.setattr(versions, "installed", lambda home=None: {"codex": versions.Installed("/usr/local/bin/codex", "99.0.0")})
    return app


def _map(v1):
    as_plain_program(v1)
    answer = v1.client.get(MAP, headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200, answer.json()
    return answer.json()


def _registry():
    return load_blackbox("dashboard.docs_routes.agent_registry")


def test_the_map_carries_every_agent_of_the_registry_in_its_order_with_the_engines_version(v1):
    served, registry = _map(v1), _registry().load()
    assert [agent["id"] for agent in served["agents"]] == [agent["id"] for agent in registry["agents"]]
    assert (served["schema"], served["updated"], served["blackbox"]) == (registry["schema"], registry["updated"],
                                                                         registry["blackbox"])
    assert served["engine_version"] == load_blackbox("kernel.constants").__version__
    assert served["prompt_text"] == "Prompt text: not recorded."
    assert served["layers"] == [{"id": key, "words": words} for key, words in registry["layers"].items()]
    assert served["statuses"] == [{"id": key, "words": words} for key, words in registry["statuses"].items()]


def test_each_agents_rows_are_the_registrys_with_the_words_the_page_shows(v1):
    served, module = _map(v1), _registry()
    for agent, kept in zip(served["agents"], module.load()["agents"]):
        for name in ("name", "processes", "home_env", "profiles", "sub_agents", "not_covered", "sources"):
            assert agent[name] == kept[name], (agent["id"], name)
        assert agent["scopes"] == [{"note": "", **row} for row in kept["scopes"]]
        assert agent["launch_modes"] == [{"note": "", **row} for row in kept["launch_modes"]]
        assert agent["events"] == [{"kind": "", "why": "", **row} for row in kept["events"]]
        for row, kept_row in zip(agent["coverage"], kept["coverage"]):
            assert row["status_label"] == module.status_label(kept_row)
            assert {name: row[name] for name in kept_row} == kept_row


def test_what_is_installed_here_and_the_version_notice_are_the_old_reads(v1):
    agents = {agent["id"]: agent for agent in _map(v1)["agents"]}
    assert agents["codex"]["installed"] == {"path": "/usr/local/bin/codex", "version": "99.0.0"}
    assert "newer than the last tested version" in agents["codex"]["version_notice"]
    assert agents["claude-code"]["installed"] is None and agents["claude-code"]["version_notice"] == ""


def test_an_agent_is_refused_the_map(v1):
    as_agent(v1)
    assert v1.client.get(MAP).status_code == 403
