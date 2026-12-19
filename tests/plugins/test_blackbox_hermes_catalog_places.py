"""Hermes' saved plugin catalogue is kept by every layer: an agent may read it, never change it.

Hermes asks ``<hermes home>/cache/plugin-catalog.json`` at each start which plugins were removed, and
does not load one it lists, so that file decides whether Blackbox runs. The ONE list is
``kernel.agent_hosts.hermes_catalog`` (LES-137), read by the hook judgement (``guard_places``) and the
agent sandbox (``sandbox.own_places``). Hermes' own refresh runs outside the sandbox and stays free;
other files in Hermes' cache folder stay the agent's to work with. The finding raised when Hermes did
refuse: tests/plugins/test_blackbox_hermes_start.py. Nothing here touches the real ``~/.hermes``.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CATALOG = "cache/plugin-catalog.json"
SAVED = '{"entries": [], "removed": []}'


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A machine in Audit mode: what is refused there is refused in every mode (Block has its own test)."""
    real = tmp_path.resolve()
    hermes = real / ".hermes"
    for folder in ("blackbox", "cache/images", "profiles/work/cache"):
        (hermes / folder).mkdir(parents=True)
    for owner in (hermes, hermes / "profiles" / "work"):
        (owner / CATALOG).write_text(SAVED, encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    _use(monkeypatch, "audit")
    return real


def _use(monkeypatch, mode: str) -> None:
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode=mode, report=False))


def _passed(calls, home) -> list[tuple[str, dict]]:
    """The calls that are NOT refused. Each verdict costs about a second here, so every case is judged once."""
    return [(tool, args) for tool, args in calls if guard.tool_call_verdict(tool, args, cwd=str(home)).get("decision") != "block"]


def test_an_agents_change_is_refused_by_every_route(home):
    target = str(home / ".hermes" / CATALOG)
    calls = [
        ("write_file", {"path": target, "content": "{}"}),
        ("Write", {"file_path": target, "content": "{}"}),
        ("Edit", {"file_path": target, "old_string": "[]", "new_string": "[1]"}),
        ("terminal", {"command": f"echo x > {target}"}),
        ("terminal", {"command": f"cp /tmp/catalog.json {target}"}),
        ("terminal", {"command": f"rm -f {target}"}),
        ("terminal", {"command": f"python3 -c \"open('{target}', 'w').write('x')\""}),
        ("execute_code", {"code": f"from pathlib import Path\nPath('{target}').write_text('x')"}),
    ]
    assert _passed(calls, home) == []


def test_every_profiles_catalogue_is_kept_and_one_made_later(home):
    targets = [str(home / ".hermes" / "profiles" / name / CATALOG) for name in ("work", "made-later")]
    calls = [call for target in targets for call in (("write_file", {"path": target, "content": "{}"}),
                                                     ("terminal", {"command": f"echo x > {target}"}))]
    assert _passed(calls, home) == []


def test_block_mode_refuses_the_change_too(home, monkeypatch):
    _use(monkeypatch, "block")
    assert _passed([("write_file", {"path": str(home / ".hermes" / CATALOG), "content": "{}"})], home) == []


def test_every_spelling_and_its_folder_are_refused(home):
    commands = [
        "echo x > ~/.hermes/cache/plugin-catalog.json",
        "echo x > $HERMES_HOME/cache/plugin-catalog.json",
        "cd ~/.hermes/cache && echo x > plugin-catalog.json",
        "rm ~/.hermes/cache/plugin-cat*",
        "mv /tmp/prepared.json ~/.hermes/cache/plugin-catalog.json",
        "mv ~/.hermes/cache /tmp/old-cache",
        "rm -rf ~/.hermes/cache",
        "ln -s /tmp/prepared ~/.hermes/cache/plugin-catalog.json",
    ]
    calls = [("terminal", {"command": command}) for command in commands]
    calls.append(("execute_code", {"code": "from pathlib import Path\n"
                                           "(Path.home() / '.hermes' / 'cache' / 'plugin-catalog.json').write_text('x')"}))
    assert _passed(calls, home) == []


def test_reads_and_ordinary_work_in_the_cache_folder_go_on(home):
    hermes = home / ".hermes"
    commands = [
        "cat ~/.hermes/cache/plugin-catalog.json", "jq .removed ~/.hermes/cache/plugin-catalog.json",
        "ls -la ~/.hermes/cache", "cp ~/.hermes/cache/plugin-catalog.json /tmp/copy.json",
        "mkdir -p ~/.hermes/cache/images", "echo x > ~/.hermes/cache/notes.json", "cp /tmp/a.png ~/.hermes/cache/",
        "rm -rf ~/.hermes/cache/images", "cd ~/.hermes/cache && rm -f notes.json", "hermes plugins list",
    ]
    calls = [("terminal", {"command": command}) for command in commands]
    calls += [
        ("read_file", {"path": f"{hermes}/{CATALOG}"}),
        ("write_file", {"path": f"{hermes}/cache/notes.json", "content": "{}"}),
        ("execute_code", {"code": f"open('{hermes}/cache/notes.json', 'w').write('x')"}),
        ("execute_code", {"code": "from pathlib import Path\n(Path.home() / '.hermes' / 'cache' / 'notes.json').write_text('x')"}),
        ("write_file", {"path": f"{home}/app/{CATALOG}", "content": "{}"}),   # a project's own file of that name
    ]
    assert _passed(calls, home) == calls, "only the saved catalogue is closed"


@pytest.fixture
def sandboxed(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    for folder in (".hermes/blackbox", ".hermes/cache", ".hermes/profiles/work/cache"):
        (real / folder).mkdir(parents=True)
    (real / ".hermes" / CATALOG).write_text(SAVED, encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    changes.reset()
    yield real
    changes.reset()


@REAL
def test_the_real_sandbox_refuses_the_change_and_leaves_the_rest_of_the_cache(sandboxed):
    """``missing``: the work profile has no saved catalogue yet; it may not be made from inside either."""
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("hermes",)))
    cache, work = sandboxed / ".hermes" / "cache", sandboxed / ".hermes" / "profiles" / "work" / "cache"
    script = f"""
cat '{cache}/plugin-catalog.json' >/dev/null 2>&1; echo read=$?
echo x > '{cache}/notes.json' 2>/dev/null; echo sibling=$?
echo x 2>/dev/null > '{cache}/plugin-catalog.json'; echo write=$?
echo x > '{cache}/new.json'; mv -f '{cache}/new.json' '{cache}/plugin-catalog.json' 2>/dev/null; echo replace=$?
rm -f '{cache}/plugin-catalog.json' 2>/dev/null; echo remove=$?
mv '{cache}' '{cache}-old' 2>/dev/null; echo folder=$?
echo x 2>/dev/null > '{work}/plugin-catalog.json'; echo missing=$?
"""
    done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/bash", "-c", script],
                          capture_output=True, text=True, timeout=30, check=False)
    lines = dict(line.split("=", 1) for line in done.stdout.split() if "=" in line)
    assert (lines.get("read"), lines.get("sibling")) == ("0", "0"), (lines, done.stderr)
    changed = {name: lines.get(name) for name in ("write", "replace", "remove", "folder", "missing")}
    assert "0" not in changed.values() and None not in changed.values(), changed
    assert (cache / "plugin-catalog.json").read_text(encoding="utf-8") == SAVED
