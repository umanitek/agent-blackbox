"""A glob over a protected folder is judged like a search over it (FIX-0585).

Claude Code's ``Glob`` with ``path: ~/.ssh`` (or a pattern ``~/.ssh/*``) was not flagged, while
``Grep`` over the same folder was: the glob's folder read as a plain read of the folder, which no
``~/.ssh/*`` rule matches. A glob reaches its pattern's fixed folder, filtered by its last part, so
``**/*.py`` under the home folder is still left alone.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection.paths import protected

PROTECTED = ["~/.ssh/*"]


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_text("key", encoding="utf-8")
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "app.py").write_text("", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("tool, args", [
    ("Glob", {"pattern": "*", "path": "~/.ssh"}),
    ("Glob", {"pattern": "~/.ssh/*"}),
    ("Glob", {"pattern": "**/id_*", "path": "~"}),
    ("glob_file_search", {"glob_pattern": "*", "target_directory": "~/.ssh"}),
])
def test_a_glob_that_lists_a_protected_folder_is_found(home, tool, args):
    assert protected.detect_custom_fileaccess(tool, args, PROTECTED)


@pytest.mark.parametrize("args", [{"pattern": "**/*.py", "path": "~"}, {"pattern": "*.py", "path": "~/project"}])
def test_a_glob_that_cannot_name_a_protected_file_is_left_alone(home, args):
    assert protected.detect_custom_fileaccess("Glob", args, PROTECTED) == []
