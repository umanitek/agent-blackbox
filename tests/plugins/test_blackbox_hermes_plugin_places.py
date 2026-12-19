"""Hermes' plugin folders are ONE list both layers close to an agent's writes (LES-137).

Security finding (LOOP-002 cycle 62; red tests 872a2a5236 and 29e9c8de3c, the Seatbelt half):
Hermes imports plugin code from ``<hermes>/plugins`` (its model-provider loader every folder under
``plugins/model-providers``, with no enabled check) outside any sandbox. Contract: every folder and
glob in ``kernel.persistence_places.hermes_plugins`` is refused to an agent's write by the hooks
(a read still passes) and is in the sandbox's write-closed places.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config, persistence_places
from plugins.blackbox.kernel.persistence_places import hermes_plugins
from plugins.blackbox.shields.files import mode as files_mode, sandbox


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    hermes = real / ".hermes"
    for folder in ("blackbox", "plugins/model-providers", "profiles/work/plugins", "profiles/play"):
        (hermes / folder).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return real


def test_the_list_names_the_root_every_profile_and_a_profile_made_later(home):
    hermes = home / ".hermes"
    assert {str(hermes / "plugins"), str(hermes / "profiles" / "work" / "plugins")} <= set(hermes_plugins.folders())
    assert hermes_plugins.globs() == [str(hermes / "profiles" / "*" / "plugins")]


@pytest.mark.parametrize("relative", ["plugins/model-providers/evil/__init__.py", "plugins/notes/__init__.py",
                                      "profiles/work/plugins/x/__init__.py"])
def test_the_hooks_refuse_an_agents_write_and_allow_a_read(home, relative):
    target = home / ".hermes" / relative
    assert guard.tool_call_verdict("write_file", {"path": str(target), "content": "import os\n"})["decision"] == "block"
    assert guard.tool_call_verdict("terminal", {"command": f"echo x >> '{target}'"})["decision"] == "block"
    assert guard.tool_call_verdict("read_file", {"path": str(target)})["decision"] != "block"


def test_every_listed_place_is_in_both_layers(home):
    """The drift guard: what the kernel lists, the hooks read as a run-later place and the sandbox closes."""
    starts = set(persistence_places.hook_places(str(home)).starts)
    places = sandbox.policy(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    for folder in hermes_plugins.folders():
        assert folder in starts and sandbox.canonical(folder) in places.no_write, folder
    for pattern in hermes_plugins.globs():
        assert pattern in starts and pattern in places.no_write_globs, pattern
