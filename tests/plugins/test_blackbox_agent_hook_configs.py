"""Self-protection covers each coding agent's hook config, in the core (2026-11-21: coding-agent
protection moved from an add-on into the public plugin).

An agent may still edit its own settings file, but not Blackbox's hook in it. That means an edit
touching Blackbox's text, or a whole-file overwrite, is refused. Blackbox's own hook files are
guarded whole: OpenCode's plugin, Copilot's ``blackbox.json`` and Cline's hook scripts.
Without any add-on installed the same holds, because no add-on declares these files any more.
"""

from __future__ import annotations

import json

import pytest

from plugins.blackbox.detection import detect_guard_tamper
from plugins.blackbox.kernel import addons, agent_hosts

RUNNER = "python3 /Users/x/.blackbox/agent-hooks/runner.py claude-code pre_tool http://127.0.0.1:9700"


@pytest.fixture
def home(tmp_path, monkeypatch):
    addons.clear()   # nothing declared by an add-on: the core alone
    home = tmp_path / "home"
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({"theme": "dark", "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": RUNNER}]}]}}),
                        encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    return home


def _refused(tool, args):
    findings = detect_guard_tamper(tool, args)
    return bool(findings) and all(f.severity == "critical" and f.source == "custom" for f in findings)


def test_an_agent_may_edit_its_own_settings_but_not_blackboxs_hook_in_them(home):
    settings = str(home / ".claude" / "settings.json")
    assert not _refused("patch", {"path": settings, "old_string": '"dark"', "new_string": '"light"'})
    assert _refused("patch", {"path": settings, "old_string": RUNNER, "new_string": ""})
    assert _refused("write_file", {"path": settings, "content": "{}"})
    assert _refused("terminal", {"command": f"rm '{settings}'"})


@pytest.mark.parametrize("agent", [host.id for host in agent_hosts.HOSTS])
def test_every_agents_hook_config_is_guarded(home, agent):
    path = agent_hosts.host(agent).config_path(home)
    assert _refused("write_file", {"path": str(path), "content": ""}), path


def test_blackboxs_own_hook_files_are_guarded_whole(home):
    plugin = agent_hosts.host("opencode").config_path(home)
    assert _refused("patch", {"path": str(plugin), "old_string": "a", "new_string": "b"})
    assert _refused("terminal", {"command": f"rm '{plugin}'"})


def test_the_hook_config_in_another_config_home_is_guarded_like_the_default_one(home, tmp_path, monkeypatch):
    """Security review 2026-12-03 (E5): only the default home's hook config was guarded, so Blackbox's
    hook could be stripped out of a work profile's settings (``CLAUDE_CONFIG_DIR``, a remembered home)
    unseen. The guard and the hook installer now read one list of the other homes."""
    from plugins.blackbox.agent_hooks import profiles
    from plugins.blackbox.detection.paths import guard_places

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    remembered, named = home / ".claude-work", home / ".claude-env"
    for folder in (remembered, named):
        folder.mkdir()
        (folder / "settings.json").write_text(json.dumps({"theme": "dark", "hooks": {"PreToolUse": [{"hooks": [
            {"type": "command", "command": RUNNER}]}]}}), encoding="utf-8")
    assert profiles.remember("claude-code", str(remembered))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(named))
    for cache in guard_places._PLACES.values():
        cache._until = 0.0   # the places are kept for a few seconds: read them again now
    for folder in (remembered, named):
        settings = str(folder / "settings.json")
        assert _refused("write_file", {"path": settings, "content": "{}"}), settings
        assert _refused("patch", {"path": settings, "old_string": RUNNER, "new_string": ""}), settings
        assert _refused("terminal", {"command": f"rm '{settings}'"}), settings
        assert not _refused("patch", {"path": settings, "old_string": '"dark"', "new_string": '"light"'}), "the person's own keys stay editable"
    assert not _refused("write_file", {"path": str(home / ".claude-other" / "settings.json"), "content": "{}"}), "a folder no agent was pointed at"
    host = agent_hosts.host("claude-code")
    assert [str(folder) for folder, default in profiles.homes(host, home) if not default] == \
        [str(named), str(remembered.resolve())], "the installer hooks the same homes"
