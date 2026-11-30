"""Uninstall takes back what Blackbox made outside its data folder (FIX-0582).

After an uninstall ``~/.cache/blackbox`` (the hooks' spool folder's parent) remained, and
``~/.zshrc`` / ``~/.zshenv`` remained empty although Blackbox had created them for its PATH block.
A startup file Blackbox created goes when nothing but its own lines is left in it; a file the
person had, even an empty one, is never deleted.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox.kernel import shell_path
from plugins.blackbox.setup import uninstall_data

FOLDER = Path("/opt/blackbox/agent-bin")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    return tmp_path


def test_a_startup_file_blackbox_created_is_removed_with_its_block(home):
    assert not (home / ".zshrc").exists() and not (home / ".zshenv").exists()
    shell_path.add(FOLDER, home)
    assert shell_path.BEGIN in (home / ".zshrc").read_text(encoding="utf-8")
    shell_path.remove(home)
    assert not (home / ".zshrc").exists() and not (home / ".zshenv").exists()


def test_the_persons_own_files_stay_even_when_empty(home):
    (home / ".zshrc").write_text("", encoding="utf-8")                  # the person's, empty
    shell_path.add(FOLDER, home)                                         # .zshenv: Blackbox's
    with open(home / ".zshenv", "a", encoding="utf-8") as handle:
        handle.write("export EDITOR=vim\n")                              # the person wrote in it later
    shell_path.remove(home)
    assert (home / ".zshrc").read_text(encoding="utf-8") == ""
    assert (home / ".zshenv").read_text(encoding="utf-8") == "export EDITOR=vim\n"


def test_deleting_data_takes_back_the_spool_folders_parent(home):
    spool = home / ".cache" / "blackbox" / "hook-spool"
    spool.mkdir(parents=True)
    (spool / "event.json").write_text("{}", encoding="utf-8")
    (home / ".cache" / "other-app").mkdir()
    uninstall_data._delete_data(SimpleNamespace(blackbox_home=home / "bb", dkg_home=None, shim=None), [])
    assert not (home / ".cache" / "blackbox").exists() and (home / ".cache" / "other-app").is_dir()
