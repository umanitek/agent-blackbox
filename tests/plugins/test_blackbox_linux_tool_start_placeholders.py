"""The tool start files and folders (kernel ``persistence_places.tool_start``) next to the Linux
placeholders that the launcher makes at EVERY agent start (review of the editor-startup rebase onto
the closed-files batch):

- no tool folder (``~/.vim``, ``~/.emacs.d``, ``~/.ipython``…) is ever made: an empty one changes
  which config the tool reads;
- no tool start file gets a placeholder either, and each is NAMED with its reason in
  ``placeholders.NO_PLACEHOLDER``, so the drift test still fails any other closed file left out.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    return real


def _policy(home):
    """The Linux places, as the Linux launcher is handed them (whatever OS runs the test)."""
    folders, files, globs = persistence_places.startup_places(str(home), system="linux")
    files = [*files, *persistence_places.shell_startup_files(str(home))]
    return build([], [], [], os.path.join(str(home), "canary"), is_folder=lambda _path: True,
                 startup=(folders, files, globs))


def test_no_tool_folder_is_made_at_an_agent_start(home):
    places = _policy(home)
    closed = [path for path in places.startup_folders if persistence_places.tool_start.is_start(path)]
    assert len(closed) >= len(persistence_places.tool_start.FOLDERS), f"precondition: the tool folders are closed: {closed}"
    folders, _files = placeholders.every(places, str(home))
    made = [path for path in folders if persistence_places.tool_start.is_start(path)]
    assert made == [], f"tool folders made at every start: {made}"


def test_no_tool_start_file_gets_a_placeholder_and_each_is_named_with_its_reason(home):
    _folders, files = placeholders.every(_policy(home), str(home))
    assert not [path for path in files if persistence_places.tool_start.is_start(path)]
    for name in persistence_places.tool_start.FILES:
        assert placeholders.NO_PLACEHOLDER.get(name), f"~/{name} has no named reason for having no placeholder"
    assert all(placeholders.NO_PLACEHOLDER.values())
    assert set(placeholders.NO_PLACEHOLDER) >= {os.path.normpath(name) for name in persistence_places.tool_start.FILES}
