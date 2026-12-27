"""The Linux agent sandbox closes an editor's PROFILE settings as it closes the main ones.

An editor runs what ``User/settings.json``, ``mcp.json`` and ``tasks.json`` name at its next start, and the same files in
every profile (``User/profiles/<id>/``). The hooks judged both; the sandbox got only the main ones, so what an agent
started could write a profile's. Every editor in the one list (``persistence_places.editors``) is held here.

A profile made after the agent started is a known limit: a mount needs something to cover.

The live tests run the real launcher (``tests/plugins/_blackbox_linux_live.py``).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.kernel.persistence_places import editors
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders, profile
from tests.plugins._blackbox_linux_live import live_launcher
from tests.waiting import wait_until

LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="a real Linux sandbox needs Linux")
RUNTIME = "/run/user/1000"
ROOTS = [root.removeprefix("{home}/") for editor in editors.EDITORS for root in editor.linux]
MINE = '{"mine": 1}\n'


@pytest.fixture
def home(tmp_path_factory, monkeypatch):
    """A home with every editor, each with a profile that has settings only (as one made for a theme does)."""
    real = tmp_path_factory.mktemp("home").resolve()
    monkeypatch.setenv("HOME", str(real))
    for variable in ("XDG_CONFIG_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(variable, raising=False)
    for root in ROOTS:
        folder = real / root / "User/profiles/work"
        folder.mkdir(parents=True)
        (folder / "settings.json").write_text(MINE, encoding="utf-8")
    return real


def _places(home):
    return build([], [], [], str(home / "canary"), startup=persistence_places.startup_places(str(home), (), "linux"))


def _policy(home) -> str:
    return profile.render(_places(home), "sha256:" + "0" * 64, home=str(home), runtime=RUNTIME)


@pytest.mark.parametrize("name", editors.USER_FILES)
@pytest.mark.parametrize("root", ROOTS)
def test_every_editors_profile_files_are_closed_and_the_missing_ones_get_a_placeholder(home, root, name):
    assert f"startup-ro-glob {home / root}/User/profiles/*/{name}" in _policy(home).splitlines()
    _folders, files = placeholders.wanted(_places(home), str(home))
    assert (str(home / root / "User/profiles/work" / name) in files) is (name != "settings.json")


def test_the_sandbox_and_the_hooks_close_the_same_wildcards(home):
    """One list (LES-137); a config folder the person moved is in both."""
    os.environ["XDG_CONFIG_HOME"] = str(home / "moved")
    try:
        closed = set(persistence_places.startup_places(str(home), (), "linux")[2])
        judged = set(persistence_places.hook_places(str(home), ()).starts)
    finally:
        del os.environ["XDG_CONFIG_HOME"]
    assert f"{home}/moved/Code/User/profiles/*/settings.json" in closed
    assert closed <= judged


def test_no_placeholder_is_made_through_a_linked_profile_or_config_folder(home):
    profiles = home / ".config/Code/User/profiles"
    (profiles / "work").rename(home / "elsewhere")
    (profiles / "work").symlink_to(home / "elsewhere")
    _folders, files = placeholders.wanted(_places(home), str(home))
    assert not [path for path in files if path.startswith(str(profiles)) or "elsewhere" in path]
    (home / ".config").rename(home / "dotconfig")
    (home / ".config").symlink_to(home / "dotconfig")
    _folders, files = placeholders.wanted(_places(home), str(home))
    assert not [path for path in files if "/profiles/" in path and "/.var/" not in path]


def _start(home, script: str) -> subprocess.Popen[str]:
    policy = home / "blackbox" / "sandbox" / "agent.policy"   # the launcher takes a policy only from such a folder
    policy.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    policy.write_text(_policy(home), encoding="utf-8")
    (home / "project").mkdir(exist_ok=True)
    return subprocess.Popen([live_launcher(), "run", "--policy", str(policy), "--", "/bin/sh", "-c", script], cwd=home / "project",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")


@LINUX
def test_a_real_sandboxed_program_can_not_change_or_add_a_profiles_settings(home):
    """Written, replaced by a rename, removed, made where missing, and the profile's folder swapped: for every editor."""
    work = [home / root / "User/profiles/work" for root in ROOTS]
    script = "".join(f"cd '{folder}'; echo theirs > settings.json; echo theirs > t; mv t settings.json; rm -f settings.json; "
                     f"echo theirs > tasks.json; echo theirs > mcp.json; cd ..; mv work old; mkdir work; echo theirs > work/tasks.json; " for folder in work)
    out, _ = _start(home, script + "echo ran").communicate(timeout=60)
    assert out.endswith("ran\n"), out[-400:]
    for folder in work:
        assert (folder / "settings.json").read_text(encoding="utf-8") == MINE, folder
        assert [(folder / name).read_text(encoding="utf-8") for name in ("tasks.json", "mcp.json")] == ["", ""], folder


@LINUX
def test_what_is_beside_a_profiles_settings_stays_the_agents_to_use(home):
    work = home / ".config/Code/User/profiles/work"
    out, _ = _start(home, f"set -e; cd '{work}'; cat settings.json; echo 1 > k.tmp; mv k.tmp keybindings.json; mkdir -p snippets/a; "
                          "mv snippets/a snippets/b; rm -r snippets; echo ran").communicate(timeout=60)
    assert out.endswith(MINE + "ran\n"), out[-400:]
    assert (work / "keybindings.json").read_text(encoding="utf-8") == "1\n"


@LINUX
def test_a_profile_the_person_saves_while_the_agent_runs_is_closed_again(home):
    """The editor, outside, saves by a rename: the cover goes with the old file, and the launcher closes the new one."""
    settings = home / ".config/Code/User/profiles/work/settings.json"
    agent = _start(home, f"echo up > up; while [ ! -e go ]; do sleep 0.1; done; n=0; while [ -w '{settings}' ] && [ $n -lt 200 ]; do "
                         f"sleep 0.1; n=$((n+1)); done; echo theirs > '{settings}'; echo ran")
    wait_until((home / "project/up").exists, timeout=30, what="the sandboxed program to start")
    fresh = settings.with_suffix(".new")
    fresh.write_text('{"mine": 2}\n', encoding="utf-8")
    fresh.replace(settings)
    (home / "project/go").touch()
    out, _ = agent.communicate(timeout=60)
    assert out.endswith("ran\n") and settings.read_text(encoding="utf-8") == '{"mine": 2}\n', out[-400:]
