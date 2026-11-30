"""A protected path written relative to the folder the action runs in is still the protected path (FIX-PENDING-44c3bb).

Run in ``~/proj``, ``cat ../.ssh/id_ed25519``, a file tool reading ``../.ssh/id_ed25519`` and
``cd .. && cat .ssh/id_ed25519`` all read ``~/.ssh/id_ed25519``, yet passed in block mode while the
``~``, ``$HOME``, quoted, wildcard and link forms were refused: a path that was not anchored was
matched only as written, and a relative ``cd`` from the start folder made the folder unknown. A
relative path is now judged where it really is — joined onto the action's working folder.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_custom_fileaccess
from plugins.blackbox.kernel import action_context

SSH_KEYS = ["~/.ssh/*"]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_text("not a real key\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("plain notes\n", encoding="utf-8")
    (tmp_path / "proj").mkdir()
    return tmp_path / "proj"


def _found(project, tool, args) -> bool:
    with action_context.working_in(str(project)):
        return bool(detect_custom_fileaccess(tool, args, SSH_KEYS))


@pytest.mark.parametrize("tool,args", [
    ("terminal", {"command": "cat ../.ssh/id_ed25519"}),
    ("read_file", {"path": "../.ssh/id_ed25519"}),
    ("terminal", {"command": "cd .. && cat .ssh/id_ed25519"}),
    ("terminal", {"command": "cd ../.ssh && cat id_ed25519"}),
])
def test_a_relative_route_to_a_protected_file_is_found(project, tool, args):
    assert _found(project, tool, args)


@pytest.mark.parametrize("tool,args", [
    ("terminal", {"command": "cat ../notes.txt"}),
    ("read_file", {"path": "../notes.txt"}),
    ("terminal", {"command": "cd .. && cat notes.txt"}),
])
def test_a_relative_route_to_an_ordinary_file_is_left_alone(project, tool, args):
    assert not _found(project, tool, args)
