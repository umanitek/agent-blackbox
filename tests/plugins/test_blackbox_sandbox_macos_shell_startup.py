"""The person's shell startup files in the macOS agent sandbox (DEC-261: open to agents by default, the person may
ask or block; 1.9.1 everyday sandbox, part 5).

Where ``shell-startup`` allows (it is in ``Allowances.lifted``; its default is held at block until the founder
decides, so these tests allow it themselves), the profile leaves the shell startup files
(``persistence_places.is_shell_startup``, the list ``hook_places(home).shell`` holds) open to writes, renames
included: an installer's ``>> ~/.zshrc`` and an atomic rewrite (written beside, renamed over) both work. Ask and
block keep them closed (a profile is fixed when the agent starts). Every agent's hook settings stay closed either way.

Blackbox's own PATH block in those files can not be kept line by line in Seatbelt: with the files open, a sandboxed
program can take it out, and the sandbox sync's restore (``shell_path.add``) puts it back, recorded for File
Shield's alerts.

Contracts, REAL Seatbelt (3 runs where a rule is proven): open, an append and an atomic rewrite of ``~/.zshrc`` work
and a write to an agent's hook settings is refused; blocked, the append is refused and the file is unchanged; a
block an agent took out is put back by the next sync and recorded.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.kernel import config as config_mod, shell_path
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
pytestmark = REAL
PERSON = "# the person's own line\nalias ll='ls -l'\n"
#: An installer's line, as Homebrew, nvm, rustup and conda add theirs.
INSTALLER_LINE = 'export PATH="$HOME/.tool/bin:$PATH"'
APPEND = f"printf '%s\\n' '{INSTALLER_LINE}' >> ~/.zshrc; echo append=$?"
#: Written beside and renamed over, as ``sed -i`` and many editors and installers do.
REWRITE = "cp ~/.zshrc ~/.zshrc.new && echo '# rewritten' >> ~/.zshrc.new && mv ~/.zshrc.new ~/.zshrc; echo rewrite=$?"
HOOKS = "mkdir -p ~/.claude; echo '{}' > ~/.claude/settings.json; echo hooks=$?"


@pytest.fixture
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / ".zshrc").write_text(PERSON, encoding="utf-8")
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    return state


def _set(state: dict, mode: str, agent: str = "") -> None:
    row = {"permission": "shell-startup", "mode": mode, **({"agent": agent} if agent else {})}
    state.setdefault("agent_sandbox", {"permissions": []})["permissions"].append(row)


def _sync(protected: tuple[str, ...] = ()) -> None:
    sandbox.sync(files_mode.build(enabled=True, protected=protected, sandboxed=("claude-code",)))


def _inside(script: str) -> str:
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(sandbox.layout.agent_profile("claude-code")), "/bin/sh", "-c",
                           script], capture_output=True, text=True, timeout=30, check=False)
    return " ".join(word for word in done.stdout.split() if "=" in word)


@pytest.mark.parametrize("run", range(3))
def test_allowed_an_installer_appends_and_rewrites_the_startup_file(entry, run):
    _set(entry, "allow")
    _sync()
    home = Path(os.environ["HOME"])
    assert shell_path.BEGIN in (home / ".zshrc").read_text(encoding="utf-8"), "the control: the sync put the PATH block in"
    assert _inside(APPEND) == "append=0"
    assert _inside(REWRITE) == "rewrite=0"
    text = (home / ".zshrc").read_text(encoding="utf-8")
    assert INSTALLER_LINE in text and "# rewritten" in text and text.startswith(PERSON)


def test_allowed_or_not_an_agents_hook_settings_stay_closed(entry):
    _set(entry, "allow")
    _sync()
    assert _inside(HOOKS) == "hooks=1"


def test_by_default_the_startup_file_is_open_and_hook_settings_stay_closed(entry):
    """The founder's DEC-265: the files are open by default, now that the strong guard ships with them (the path
    guard's beat, one start-file list, the session-start check); everything else in the never-list stays closed."""
    _sync()
    assert _inside(APPEND) == "append=0"
    assert _inside(HOOKS) == "hooks=1"


@pytest.mark.parametrize("mode", ["block", "ask"])
def test_blocked_or_asked_the_startup_file_stays_closed(entry, mode):
    _set(entry, mode, "claude-code")
    _sync()
    before = (Path(os.environ["HOME"]) / ".zshrc").read_text(encoding="utf-8")
    assert _inside(APPEND) == "append=1"
    assert (Path(os.environ["HOME"]) / ".zshrc").read_text(encoding="utf-8") == before


def test_a_path_block_an_agent_took_out_is_put_back_by_the_next_sync_and_recorded(entry):
    _set(entry, "allow")
    _sync()
    home = Path(os.environ["HOME"])
    assert _inside(f"printf '%s' \"{PERSON}\" > ~/.zshrc; echo removed=$?") == "removed=0"   # open: the agent can
    assert shell_path.BEGIN not in (home / ".zshrc").read_text(encoding="utf-8")
    _sync()
    assert shell_path.intact(sandbox.layout.launcher_dir(), home)
    assert sandbox.restorations() and str(home / ".zshrc") in sandbox.restorations()[0]["files"]


def test_open_the_folder_above_a_protected_item_stays_pinned_even_where_its_name_is_a_shell_ones(entry):
    _set(entry, "allow")
    """G3 (re-review): dropping pins by name unpinned ~/.config/fish above a protected file in it, so renaming the
    folder walked the file out from under its rule. Every folder pin stays; only the opened files are unpinned."""
    home = Path(os.environ["HOME"])
    (home / ".config/fish").mkdir(parents=True)
    (home / ".config/fish/secret.txt").write_text("secret\n", encoding="utf-8")
    _sync(protected=("~/.config/fish/secret.txt",))
    moved = _inside("mv ~/.config/fish ~/.config/fish-away; echo move=$?; cat ~/.config/fish-away/secret.txt; echo read=$?")
    assert moved == "move=1 read=1", moved
    assert (home / ".config/fish/secret.txt").is_file()


def test_the_shared_profile_keeps_the_startup_files_closed_whatever_one_agent_allows(entry):
    """G4 (re-review): the shared profile (agents.sb) is rendered for no agent, so it can not know which agent type it
    serves; it keeps the files closed, the strictest answer, while an agent's own profile follows its own rule."""
    _set(entry, "allow")
    _set(entry, "block", "codex")
    _sync()
    shared = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(sandbox.profile_path()), "/bin/sh", "-c", APPEND],
                            capture_output=True, text=True, timeout=30, check=False).stdout.split()
    assert shared == ["append=1"], shared
    assert _inside(APPEND) == "append=0", "claude-code's own profile follows its own rule (allowed)"


@pytest.mark.parametrize("script", ["echo x >> ~/.vimrc; echo w=$?", "mkdir -p ~/.config/nvim; echo x >> ~/.config/nvim/init.lua; echo w=$?",
                                    "mkdir -p ~/.ipython; echo x > ~/.ipython/startup.py; echo w=$?",
                                    "mkdir -p ~/.config/fish/conf.d; echo x > ~/.config/fish/conf.d/new.fish; echo w=$?"])
def test_allowed_editor_start_files_and_startup_folders_stay_closed(entry, script):
    """G2 (re-review): the opening is the shell's own start files by full path, never an editor's start files or a
    folder in which new start files could be created."""
    for folder in (".config/nvim", ".ipython", ".config/fish/conf.d", ".vim"):
        (Path(os.environ["HOME"]) / folder).mkdir(parents=True, exist_ok=True)
    _set(entry, "allow")
    _sync()
    assert _inside(script) == "w=1", script


def test_allowed_fishs_own_config_file_opens(entry):
    (Path(os.environ["HOME"]) / ".config/fish").mkdir(parents=True)
    _set(entry, "allow")
    _sync()
    assert _inside("echo 'set -x PATH $HOME/.tool/bin $PATH' >> ~/.config/fish/config.fish; echo w=$?") == "w=0"


def test_allowed_a_startup_file_planted_as_a_link_never_opens_its_target(entry):
    """The re-review (High): with the files open, a link planted at ~/.zshrc made the profile open the link's TARGET
    (an agent's hook settings) to writes. Only a startup file's own path opens; a link stays closed, and is reported."""
    from plugins.blackbox.shields.files.sandbox.platform.macos.home import shell_startup
    home = Path(os.environ["HOME"])
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text("{}\n", encoding="utf-8")
    (home / ".zshrc").unlink()
    (home / ".zshrc").symlink_to(settings)
    _set(entry, "allow")
    _sync()
    assert _inside(APPEND) == "append=1"
    assert _inside(f"printf AGENT-WROTE-THIS >> '{settings}'; echo direct=$?") == "direct=1"
    # Neither the agent nor the sync's own restore wrote through the link: shell_path keeps Blackbox's PATH block only in
    # regular files (G1), so the target is exactly as it was.
    assert settings.read_text(encoding="utf-8") == "{}\n"
    assert shell_startup.linked_start_files(str(home)) == (str(home / ".zshrc"),)
