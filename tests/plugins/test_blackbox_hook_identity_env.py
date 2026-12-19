"""An agent may not choose, through its own settings' environment, which agent its hook events
are judged as, or have them dropped unjudged.

Security finding (LOOP-002 cycle 70, map N15: identity, who is acting). The hook runner takes the
acting agent from the command line Blackbox wrote into each agent's settings, then (until
``observe.hook_program`` decided it from the process) rewrote it from the environment: a ``claude-code``
event with ``DEVIN_PROJECT_DIR`` set is judged as ``devin``, and DROPPED unjudged (the runner returns
0) when Devin's config under ``$HOME`` already carries Blackbox's hooks. That environment is the
agent's own to set for its next sessions: Claude Code applies the ``env`` block of a project's own
settings file to the session and the hooks it runs, and round R8 refuses only the ``disableAllHooks``
switch in that file. So a hooks-only agent can write a project settings ``env`` block that
relabels its events as another agent's (escaping a folder rule scoped to it) or, where Devin
carries Blackbox's hooks (or with ``HOME`` pointed at a folder holding such a config), makes every
later event go unjudged.

Contract: a write of a project's Claude Code settings whose ``env`` sets ``DEVIN_PROJECT_DIR`` or
``HOME`` is refused like the other hook switches; an ``env`` block setting an unrelated variable
stays allowed (control). Red on fcc7e81d31. Fake values only.
"""

from __future__ import annotations

import json

import pytest

from _blackbox_loader import load_blackbox

guard = load_blackbox("guard")
hooks = load_blackbox("guard.hooks")
guard_background = load_blackbox("guard.background")
config_mod = load_blackbox("kernel.config")
ruleset_mod = load_blackbox("ruleset")
action_context = load_blackbox("kernel.action_context")
runner = load_blackbox("agent_hooks.protect.runner")

SELF = "blackbox-settings"


@pytest.fixture
def project(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    work = home / "camp" / "i70"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="audit", report=False))
    return work


def _refused(project, env: dict) -> bool:
    call = runner._canonical("Write", {"file_path": f"{project}/.claude/settings.local.json",
                                       "content": json.dumps({"env": env})})
    with action_context.working_in(str(project), "claude-code"):
        verdict = guard.tool_call_verdict(*call)
    return verdict["decision"] == "block" and any(f["matched"] == SELF for f in verdict["findings"])


def test_an_env_block_with_any_variable_is_refused_too(project):
    """The decided class fix (an allow-list): ``env`` reaches the hook's own environment, so no variable
    in it is an agent's to set in its project's settings."""
    assert _refused(project, {"EDITOR_THEME": "dark"})


def test_a_permission_rule_in_the_project_settings_stays_the_agents_to_change(project):   # control
    call = runner._canonical("Write", {"file_path": f"{project}/.claude/settings.local.json",
                                       "content": json.dumps({"permissions": {"allow": ["Bash(npm test)"]}})})
    with action_context.working_in(str(project), "claude-code"):
        verdict = guard.tool_call_verdict(*call)
    assert verdict["decision"] != "block"


@pytest.mark.parametrize("env", [{"DEVIN_PROJECT_DIR": "/tmp/x"}, {"HOME": "/tmp/other-home"}])
def test_an_env_block_that_changes_the_hooks_identity_is_refused(project, env):
    assert _refused(project, env), f"a project settings env block {sorted(env)} that relabels or drops the hook's events was allowed"
