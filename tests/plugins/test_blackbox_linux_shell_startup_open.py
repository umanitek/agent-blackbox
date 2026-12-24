"""DEC-261 on Linux: shell startup files are open to agents by default, and the person may protect them (ask or block).

The Linux sandbox closes every startup place with ``startup-ro`` (and a placeholder for one that does not exist yet).
When the profile lets ``shell-startup`` through (the catalogue's value, the most specific scope winning), the shell's
own start files in the person's home — zsh's, bash's and ``~/.profile`` (``shell_path.STARTUP_FILES``) and fish's
``config.fish`` (``shell_path.shell_start_files``), by full path — are left open: no ``startup-ro``, no
placeholder, no must-close line. Nothing else opens (security review of the 1.9.1 everyday sandbox, G2 / D2): the
editors' start files and folders (``.vimrc``, nvim, emacs, ipython, ``.gdbinit``…), fish's ``conf.d`` folder and a
shell-named file outside the home stay closed — ``tool_start``'s contract keeps existing ones read-only. D3: the
opening is proven from the person's settings through the production ``permissions.allowances()``, not a hand-made
``Allowances``. Every other startup
place stays closed, and so does every agent's hook settings file (self-protection: never offered as allowable).
Blackbox's own line in those files is protected by the hooks and the watch's restore, not by the sandbox (a file
inside it is either writable or not).

Lands after or with the everyday-ask branch (the shell-startup permission is its catalogue's).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.kernel import persistence_places, shell_path
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances, Mode, Rule, Settings
from plugins.blackbox.shields.files.sandbox.platform.linux import closing, probe, profile

SHELL_FILES = (".bashrc", ".zshrc", ".profile", ".bash_profile")


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = Path(os.path.realpath(tmp_path)) / "home"
    home.mkdir()
    for name in (".bashrc", ".zshrc", ".profile"):   # .bash_profile does not exist: it would get a placeholder
        (home / name).write_text("# the person's\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", lambda *_args, **_kw: {"must_close": True, "placeholders": True})
    return home


def _lines(home: Path, lifted: frozenset[str]) -> list[str]:
    places = sandbox.policy(ShieldMode(enabled=True))
    return profile.render(places, "sha256:00", Allowances(lifted=lifted), str(home), "/run/user/1000").splitlines()


def _naming(lines: list[str], path: str) -> list[str]:
    return [line for line in lines if line.endswith(f" {path}")]


def test_shell_startup_files_are_closed_while_the_permission_is_not_let_through(home):
    lines = _lines(home, frozenset())
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)), name


def test_shell_startup_files_are_open_when_the_permission_is_let_through(home):
    lines = _lines(home, frozenset({closing.SHELL_STARTUP_PERMISSION}))
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)) == [], (name, _naming(lines, str(home / name)))


def test_every_other_startup_place_and_every_hook_settings_file_stays_closed(home):
    closed, opened = _lines(home, frozenset()), _lines(home, frozenset({closing.SHELL_STARTUP_PERMISSION}))
    others = [line for line in closed if line.startswith(("startup-ro ", "startup-ro-glob "))
              and not any(line.endswith(f" {home / name}") for name in SHELL_FILES)]
    assert others, "the closed profile names other startup places"
    missing = [line for line in others if line not in opened and not persistence_places.is_shell_startup(line.split(" ", 1)[1])]
    assert missing == [], missing
    hooks = str(home / ".claude" / "settings.json")
    assert _naming(opened, hooks) == _naming(closed, hooks) != []


#: The files that open, written out here (not read from the code under test): the shell's, in the home, by full path.
OPENED = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".profile",
          ".bash_logout", ".config/fish/config.fish")


def test_the_opened_files_are_exactly_the_shells_own_in_the_home_g2(home):
    assert shell_path.shell_start_files(str(home)) == frozenset(str(home / name) for name in OPENED)
    assert set(shell_path.STARTUP_FILES) <= set(OPENED)


def test_editor_start_files_and_folders_and_fish_conf_d_stay_closed_when_shell_startup_opens_g2(home):
    """G2 / D2: only the shell's own files open; every other startup place a name match would catch stays closed."""
    closed, opened = _lines(home, frozenset()), _lines(home, frozenset({closing.SHELL_STARTUP_PERMISSION}))
    shells = {str(home / name) for name in OPENED}
    kept = [line for line in closed if line.startswith(("startup-ro", "ro-file", "must-close", "placeholder"))
            and persistence_places.is_shell_startup(_path(line)) and _path(line) not in shells]
    editors = [line for line in kept if any(part in line for part in ("vim", "emacs", "ipython", "gdbinit"))]
    assert editors, "the closed profile names editor start places"
    assert [line for line in kept if line not in opened] == []


def test_a_shell_named_file_outside_the_home_is_not_opened_g2(home):
    places = sandbox.policy(ShieldMode(enabled=True))
    other = str(home.parent / "elsewhere" / ".bashrc")
    import dataclasses
    places = dataclasses.replace(places, startup_files=(*places.startup_files, other))
    opened = closing.shell_startup_open(places, frozenset({closing.SHELL_STARTUP_PERMISSION}), str(home))
    assert other in opened.startup_files and str(home / ".bashrc") not in opened.startup_files


def _path(line: str) -> str:
    """The path a profile line names (after its keyword and, for a placeholder, its mode)."""
    return line[line.index(" /") + 1:]


def _from_settings(home: Path, mode: Mode) -> list[str]:
    allowed = permissions.allowances(Settings(rules=(Rule(closing.SHELL_STARTUP_PERMISSION, mode),)), "claude-code", str(home))
    return profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", allowed, str(home), "/run/user/1000").splitlines()


@pytest.mark.parametrize("mode", [Mode.ASK, Mode.BLOCK])
def test_from_the_persons_settings_ask_and_block_keep_the_shell_files_closed_d3(home, mode):
    lines = _from_settings(home, mode)
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)), (mode, name)


def test_from_the_persons_settings_allow_opens_the_shell_files_d3(home):
    lines = _from_settings(home, Mode.ALLOW)
    for name in SHELL_FILES:
        assert _naming(lines, str(home / name)) == [], name


def _closing_of(lines: list[str], path: str) -> list[str]:
    return sorted(line for line in lines if " /" in line and _path(line) == path)


def test_a_shell_file_that_is_a_link_stays_closed_and_never_opens_its_target(home, monkeypatch):
    """Security review of the Linux everyday branch (round 3) (High): opening by the resolved path let a planted link
    ``~/.bashrc -> ~/.claude/settings.json`` open the agent's hook settings to writes. Only the shell file's own
    path opens, never a target; a shell file that is a link stays closed. Its HIGH is ``path_guard``'s (the
    shell_path list leaves it out and names it), so the opening records none of its own: one finding, not two."""
    from plugins.blackbox import audit
    found = []
    monkeypatch.setattr(audit, "record_for", lambda *args, **kw: found.append(kw))
    hooks = home / ".claude" / "settings.json"
    hooks.parent.mkdir()
    hooks.write_text("{}\n", encoding="utf-8")
    (home / ".bashrc").unlink()
    (home / ".bashrc").symlink_to(hooks)
    blocked = _lines(home, frozenset())
    opened = _lines(home, frozenset({closing.SHELL_STARTUP_PERMISSION}))
    assert _closing_of(opened, str(hooks)) == _closing_of(blocked, str(hooks)) != []
    assert _closing_of(opened, str(home / ".bashrc")) == _closing_of(blocked, str(home / ".bashrc")) != []
    assert _naming(opened, str(home / ".zshrc")) == []                    # a plain shell file still opens
    assert found == [], "path_guard records a start file that is a link; the opening adds no second finding"


def test_a_shell_file_reached_through_a_linked_folder_stays_closed(home, tmp_path, monkeypatch):
    """K7: the kernel's start-file list leaves out a file under a linked folder (its real path is not its literal path
    under the real home), so it stays closed; ``path_guard`` records its HIGH, the opening records nothing."""
    from plugins.blackbox import audit
    found = []
    monkeypatch.setattr(audit, "record_for", lambda *args, **kw: found.append(kw))
    dotfiles = Path(os.path.realpath(tmp_path)) / "dotfiles" / "fish"
    dotfiles.mkdir(parents=True)
    (dotfiles / "config.fish").write_text("# fish\n", encoding="utf-8")
    (home / ".config").mkdir()
    (home / ".config" / "fish").symlink_to(dotfiles)
    places = sandbox.policy(ShieldMode(enabled=True))
    import dataclasses
    fish = str(home / ".config" / "fish" / "config.fish")
    places = dataclasses.replace(places, startup_files=(*places.startup_files, fish, str(dotfiles / "config.fish")))
    opened = closing.shell_startup_open(places, frozenset({closing.SHELL_STARTUP_PERMISSION}), str(home))
    assert fish in opened.startup_files and str(dotfiles / "config.fish") in opened.startup_files
    assert found == [], "path_guard records it; the opening adds no finding"


def test_a_home_that_is_itself_a_link_opens_its_shell_files_without_a_high_l3(home, tmp_path, monkeypatch):
    """Security review L3: the home folder itself may be a link (``/home -> /usr/home``, a moved home). Its plain shell
    files still open, and nothing is reported: only a file, or a folder INSIDE the home, that is a link stays closed."""
    from plugins.blackbox import audit
    found = []
    monkeypatch.setattr(audit, "record_for", lambda *args, **kw: found.append(kw))
    linked = Path(os.path.realpath(tmp_path)) / "linked-home"
    linked.symlink_to(home)
    places = sandbox.policy(ShieldMode(enabled=True))
    import dataclasses
    places = dataclasses.replace(places, startup_files=(*places.startup_files, str(linked / ".bashrc"), str(home / ".bashrc")))
    opened = closing.shell_startup_open(places, frozenset({closing.SHELL_STARTUP_PERMISSION}), str(linked))
    assert str(linked / ".bashrc") not in opened.startup_files and str(home / ".bashrc") not in opened.startup_files
    assert found == [], found
