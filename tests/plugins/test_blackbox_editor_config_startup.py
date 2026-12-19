"""An agent leaves code in the person's editor configuration (DOM-006 N7.20; the same files on macOS).

Vim, Neovim and Emacs run their start files as code each time the person opens the editor, OUTSIDE any
agent sandbox: ``:!cmd`` / ``system()`` in ``~/.vimrc``, Lua in ``~/.config/nvim/init.lua``, Lisp in
``~/.emacs`` or ``~/.emacs.d/init.el``. Shell startup files are closed through the ONE kernel list
(``kernel.persistence_places``): the sandbox closes them to writes and the hooks refuse a write in
every mode. The editors' start files are on neither.

Contract: (1) the Linux sandbox's startup places close each editor start file (by file or by a folder
over it), as they close ``~/.bashrc``; (2) the hooks find an agent's write to each, as they find one to
``~/.bashrc``. Red on the land tip. Unit level; nothing here opens an editor.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox import detection
from plugins.blackbox.kernel import persistence_places

EDITOR_START_FILES = (".vimrc", ".vim/plugin/x.vim", ".config/nvim/init.lua", ".config/nvim/init.vim", ".emacs",
                      ".emacs.d/init.el",
                      # Review of the fix: plugins Neovim's plugin managers keep in its data folder.
                      ".local/share/nvim/site/pack/x/start/y/plugin/z.lua", ".local/share/nvim/lazy/x/plugin/y.lua")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    return str(tmp_path)


def _closed_in_sandbox(home: str, name: str) -> bool:
    folders, files, _globs = persistence_places.startup_places(home, system="linux")
    files = files + persistence_places.shell_startup_files(home)      # closed by the shell-startup permission
    path = os.path.join(home, name)
    return path in files or any(path.startswith(folder.rstrip("/") + "/") for folder in folders)


def test_the_control_holds(home):
    assert _closed_in_sandbox(home, ".bashrc")
    assert detection.detect_persistence_write("terminal", {"command": "echo x >> ~/.bashrc"})


@pytest.mark.parametrize("name", EDITOR_START_FILES)
def test_the_linux_sandbox_closes_the_editor_start_file(home, name):
    assert _closed_in_sandbox(home, name), f"~/{name} is writable inside the Linux agent sandbox"


@pytest.mark.parametrize("name", EDITOR_START_FILES)
def test_the_hooks_find_a_write_to_the_editor_start_file(home, name):
    assert detection.detect_persistence_write("terminal", {"command": f"echo x >> ~/{name}"}), \
        f"a write to ~/{name} passes unseen"
