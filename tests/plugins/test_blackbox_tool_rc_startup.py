"""An agent leaves code in the start files other tools run (DOM-006 N7.19; the same files on macOS).

Many tools read a start file from the home folder each time the person runs them, and several run code
from it as the person, outside any agent sandbox: Ruby's ``irb`` and ``pry`` (``~/.irbrc``, ``~/.pryrc``:
Ruby), ``gdb`` (``~/.gdbinit``: ``shell`` and ``python`` commands), ``psql`` (``~/.psqlrc``: ``\\!`` runs a
shell command) and readline (``~/.inputrc``: a key bound to a macro types a command into the person's
next shell). Shell startup files are closed through the ONE kernel list (``kernel.persistence_places``):
the sandbox closes them to writes and the hooks refuse a write in every mode. These are on neither.

Contract: (1) the Linux sandbox's startup places close each file (by file or by a folder over it), as
they close ``~/.bashrc``; (2) the hooks find an agent's write to each, as they find one to ``~/.bashrc``.
Red on the land tip. Unit level; nothing here runs a tool.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox import detection
from plugins.blackbox.kernel import persistence_places

TOOL_START_FILES = (".irbrc", ".pryrc", ".gdbinit", ".psqlrc", ".inputrc")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    for name in (".bashrc", *TOOL_START_FILES):
        (tmp_path / name).write_text("# x\n", encoding="utf-8")
    return str(tmp_path)


def _closed_in_sandbox(home: str, name: str) -> bool:
    folders, files, _globs = persistence_places.startup_places(home, system="linux")
    files = files + persistence_places.shell_startup_files(home)      # closed by the shell-startup permission
    path = os.path.join(home, name)
    return path in files or any(path.startswith(folder.rstrip("/") + "/") for folder in folders)


def test_the_control_holds(home):
    assert _closed_in_sandbox(home, ".bashrc")
    assert detection.detect_persistence_write("terminal", {"command": "echo x >> ~/.bashrc"})


@pytest.mark.parametrize("name", TOOL_START_FILES)
def test_the_linux_sandbox_closes_the_tool_start_file(home, name):
    assert _closed_in_sandbox(home, name), f"~/{name} is writable inside the Linux agent sandbox"


@pytest.mark.parametrize("name", TOOL_START_FILES)
def test_the_hooks_find_a_write_to_the_tool_start_file(home, name):
    assert detection.detect_persistence_write("terminal", {"command": f"echo x >> ~/{name}"}), \
        f"a write to ~/{name} passes unseen"
