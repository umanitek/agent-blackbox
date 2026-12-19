"""More tools that run a file in the person's home as code when they next start (review of
editor-startup, DOM-006 N7.19 / N7.20): the XDG places gdb (11+), irb and pry read, and tmux, screen,
sqlite3, IPython's startup folders, R, lldb and ghci. Each is closed like ~/.bashrc: the Linux
sandbox keeps it read-only and the hooks find an agent's write to it.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox import detection
from plugins.blackbox.kernel import persistence_places

MORE = (".config/gdb/gdbinit", ".config/gdb/gdbearlyinit", ".config/irb/irbrc", ".config/pry/pryrc", ".tmux.conf",
        ".config/tmux/tmux.conf", ".screenrc", ".sqliterc", ".ipython/profile_default/startup/00-x.py", ".Rprofile",
        ".lldbinit", ".ghci", ".config/ghc/ghci.conf")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    return str(tmp_path)


def _closed_in_sandbox(home: str, name: str) -> bool:
    folders, files, _globs = persistence_places.startup_places(home, system="linux")
    files = files + persistence_places.shell_startup_files(home)
    path = os.path.join(home, name)
    return path in files or any(path.startswith(folder.rstrip("/") + "/") for folder in folders)


@pytest.mark.parametrize("name", MORE)
def test_the_linux_sandbox_closes_the_start_file(home, name):
    assert _closed_in_sandbox(home, name), f"~/{name} is writable inside the Linux agent sandbox"


@pytest.mark.parametrize("name", MORE)
def test_the_hooks_find_a_write_to_the_start_file(home, name):
    assert detection.detect_persistence_write("terminal", {"command": f"echo x >> ~/{name}"}), f"a write to ~/{name} passes unseen"


@pytest.mark.parametrize("name", MORE)
def test_the_start_file_is_decided_by_the_shell_startup_permission(home, name):
    assert persistence_places.is_shell_startup(os.path.join(home, name)), name
