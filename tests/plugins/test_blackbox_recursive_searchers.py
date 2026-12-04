"""Recursive search tools reach a protected folder through the folder they search (FIX-0640,
pentest 2026-12-03).

``ag x ~``, ``ack x ~``, ``pt``, ``sift`` and ``ugrep -r`` search every file under the folder they are
given, like ``rg`` and ``grep -r`` — but they were not on File Shield's list of recursive readers, so
searching the home folder read a protected folder in it unrefused (and the default secrets with it).
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.files import mode as files_mode, protect


@pytest.fixture
def mode(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "Documents" / "Vault").mkdir(parents=True)
    return files_mode.build(enabled=True, protected=("~/Documents/Vault",), sandboxed=())


def test_a_recursive_search_of_a_folder_above_a_protected_one_is_refused(mode):
    for command in ("ag x ~", "ack x ~", "pt x ~", "sift x ~", "ugrep -r x ~", "ugrep --recursive x ~/Documents"):
        assert protect.detect("terminal", {"command": command}, mode), command


def test_a_search_elsewhere_is_left_alone(mode):
    for command in ("ag TODO ./src", "ack x /tmp/project", "ugrep x notes.txt"):
        assert not protect.detect("terminal", {"command": command}, mode), command
