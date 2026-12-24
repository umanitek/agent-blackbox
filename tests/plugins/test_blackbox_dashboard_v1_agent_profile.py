"""One agent profile's detail through v1: what it actually runs under, from the real files (engine SDK M2, the agents
screen's profile page; DEC-298).

The profile page reads ``/api/agent-instances/profile`` (``agent_hooks.profile_detail``) and v1 had no route for it. Contracts for ``GET /api/v1/agents/profiles/detail``:
- the owner reads a known home's detail: the program and its signer (flat, as ``AgentProcess`` gives it), the
  instruction files in effect with their text redacted, the settings per scope, the MCP servers, the definitions,
  the sessions folder, the running flags and the risk sentences;
- a home Blackbox does not know, or an agent it does not know, is 404 (never a path a caller chooses);
- an agent caller is refused: the detail is the owner's.
Red on 13b92e843f.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

#: A token-shaped value (not a real one) the redactor removes from an instruction file's text.
SECRET = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    return build_v1(tmp_path, monkeypatch)


@pytest.fixture()
def home(tmp_path, monkeypatch):
    """Claude Code's default config home under the test's HOME, with an instruction file and its settings."""
    code_signing = load_blackbox("kernel.code_signing")
    vendor = code_signing.Signer(kind="developer_id", signer="Vendor", team="T1", verified=True)
    monkeypatch.setattr(code_signing, "describe", lambda path, run=None: vendor)
    monkeypatch.setattr(code_signing, "describe_soon", lambda path, run=None: vendor)
    monkeypatch.setattr(load_blackbox("agent_hooks.versions"), "installed", lambda home=None: {})
    profiles, hosts = load_blackbox("agent_hooks.profiles"), load_blackbox("kernel.agent_hosts")
    folder, _default = profiles.homes(hosts.BY_ID["claude-code"], Path(tmp_path / "home"))[0]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "CLAUDE.md").write_text(f"Use the deploy token {SECRET} for releases.\n", encoding="utf-8")
    (folder / "settings.json").write_text(json.dumps({"permissions": {"defaultMode": "bypassPermissions",
                                                                      "allow": ["Bash(ls:*)"]}}), encoding="utf-8")
    return folder


def _owner(v1, path, **params):
    as_plain_program(v1)
    return v1.client.get(path, params=params, headers={"X-Blackbox-Token": v1.bearer})


def test_the_owner_reads_what_a_profile_runs_under(v1, home):
    answer = _owner(v1, "/api/v1/agents/profiles/detail", agent="claude-code", home=str(home))
    assert answer.status_code == 200, answer.text
    detail = answer.json()
    assert (detail["agent"], detail["home"]) == ("claude-code", str(home))
    claude_md = next(item for item in detail["instructions"] if item["path"].endswith("CLAUDE.md"))
    assert "deploy token" in claude_md["text"] and SECRET not in answer.text   # redacted, wherever it would show
    user = next(item for item in detail["settings"] if item["scope"] == "user")
    assert user["permission_mode"] == "bypassPermissions" and user["allowed"] == ["Bash(ls:*)"]
    assert any("without asking you" in risk for risk in detail["risks"])
    for name in ("program", "version", "signature", "signer", "team", "verified", "sessions_path", "running_flags",
                 "mcp_servers", "definitions"):
        assert name in detail, name


def test_a_home_or_agent_blackbox_does_not_know_is_not_found(v1, home, tmp_path):
    stranger = tmp_path / "elsewhere"
    stranger.mkdir()
    assert _owner(v1, "/api/v1/agents/profiles/detail", agent="claude-code", home=str(stranger)).status_code == 404
    assert _owner(v1, "/api/v1/agents/profiles/detail", agent="no-such-agent", home=str(home)).status_code == 404


def test_an_agent_is_refused_the_detail(v1, home):
    as_agent(v1)
    assert v1.client.get("/api/v1/agents/profiles/detail", params={"agent": "claude-code", "home": str(home)}).status_code == 403


def test_a_missing_agent_or_home_is_a_bad_request(v1, home):
    assert _owner(v1, "/api/v1/agents/profiles/detail", agent="claude-code").status_code == 400
    assert _owner(v1, "/api/v1/agents/profiles/detail", home=str(home)).status_code == 400
