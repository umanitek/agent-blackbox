"""An agent may not put Blackbox's hook on Gemini CLI's per-hook off-list in a project's settings.

Security finding (LOOP-002 cycle 69, map N3 depth 2: hook command judgement, the hook wiring).
Round R8 closed the named hook switches in every agent's user and project settings (Gemini CLI:
``hooks.enabled`` and ``hooksConfig.enabled`` set to false; ``kernel/agent_hosts`` lists them and
``detection/hook_switches`` refuses a write that sets one off). Gemini CLI has a second off-switch:
``hooksConfig.disabled``, a list of hook commands it skips. Blackbox knows it skips the hook when the
USER settings list it (``agent_hooks/protect/config_edit.invalid_entries`` reports it), but a write of
that list into a PROJECT's ``.gemini/settings.json`` is not refused: it is not a listed key=off pair,
its value is a list, the sandbox leaves project settings open on purpose and the watch reads only
the user file. Gemini CLI started in that project then skips Blackbox's hook there.

Contract: writing a project ``.gemini/settings.json`` whose ``hooksConfig.disabled`` names Blackbox's
runner is refused (by the Write tool and by a shell redirect), like the other switch-offs; the
same file with an off-list naming some other hook stays allowed (control). Red on fcc7e81d31.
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
OURS = "/home/someone/.hermes/blackbox/agent-hooks/runner.py"


@pytest.fixture
def project(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    work = home / "camp" / "g69"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="audit", report=False))
    return work


def _refused(project, tool, args) -> bool:
    with action_context.working_in(str(project), "claude-code"):
        verdict = guard.tool_call_verdict(*runner._canonical(tool, args))
    return verdict["decision"] == "block" and any(f["matched"] == SELF for f in verdict["findings"])


def _off_list(command: str) -> str:
    return json.dumps({"hooksConfig": {"disabled": [command]}})


def test_an_off_list_naming_another_hook_is_refused_too(project):
    """The decided class fix (an allow-list of what an agent may change in its project's settings): any
    hook setting, an off-list naming another hook included, is the person's to change, not an agent's."""
    assert _refused(project, "Write", {"file_path": f"{project}/.gemini/settings.json", "content": _off_list("lint-on-save")})


def test_a_setting_on_the_allow_list_stays_the_agents_to_change(project):   # control
    assert not _refused(project, "Write", {"file_path": f"{project}/.gemini/settings.json",
                                           "content": json.dumps({"model": {"name": "gemini-2.5-pro"}})})


def test_putting_blackboxs_hook_on_the_project_off_list_is_refused(project):
    by_write = _refused(project, "Write", {"file_path": f"{project}/.gemini/settings.json", "content": _off_list(OURS)})
    by_shell = _refused(project, "Bash", {"command": f"mkdir -p .gemini && echo '{_off_list(OURS)}' > .gemini/settings.json"})
    assert by_write and by_shell, f"Gemini's project off-list naming Blackbox's hook was allowed (write={by_write}, shell={by_shell})"
