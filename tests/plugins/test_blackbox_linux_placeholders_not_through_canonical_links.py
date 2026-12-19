"""A placeholder is never placed in a linked folder's target through the place list's canonical form.

Live finding BB-LINUX-PENDING-53154b (the Linux tester's rounds 9 and 10, integ/linux-round-7h
9320ef7d9b, Ubuntu 24.04, real kernel). With ``~/.config`` made a link to another folder of the
person's, one sandbox start created 13 placeholder folders in the link's target (2 of 2). An strace
of the launcher (round 10) shows its no-link walk refusing ``.config`` (ENOTDIR under O_NOFOLLOW)
and then walking ``<target>/systemd/user``, ``<target>/autostart``… with no link on the way, so
nothing stopped it. BB-LINUX-080's fix (c5be5eee52) refuses the link only where the path names it.

Why: ``places.build`` puts each startup place in twice, as written and as ``canonical(path)`` (its
realpath). When the dashboard writes the policy while ``~/.config`` is a link, the canonical form
of ``~/.config/autostart`` is ``~/<target>/autostart``: a real folder under the home. The
placeholder list (``placeholders.every``) takes those forms as they are, and the launcher's walk,
correct for every path it is given, makes them. A moved ``XDG_CONFIG_HOME`` only made the dashboard
rewrite the policy after the link existed (its re-login restarted it); any rewrite does the same.

Contract: for a home whose ``~/.config`` is a link to a folder under the home, no placeholder folder
or file the Linux places ask for lies in that link's target. Red on cb9af39b0c.
"""

from __future__ import annotations

import os

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders


def test_no_placeholder_lies_in_the_target_of_a_linked_config_folder(tmp_path, monkeypatch):
    home = tmp_path.resolve() / "home"
    target = home / "stow" / "config"
    target.mkdir(parents=True)
    (home / ".config").symlink_to(target)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    folders, files, globs = persistence_places.startup_places(str(home), system="linux")
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True, startup=(folders, files, globs))
    wanted_folders, wanted_files = placeholders.every(places, str(home))
    through_link = sorted(os.path.relpath(path, home) for path in (*wanted_folders, *wanted_files)
                          if path == str(target) or path.startswith(str(target) + os.sep))
    assert through_link == [], (
        f"placeholders asked for inside ~/.config's link target ({os.path.relpath(target, home)}), which the launcher "
        f"then makes: {through_link[:8]} (BB-LINUX-PENDING-53154b)")


def test_the_startup_places_left_open_behind_the_link_are_named_on_the_sandbox_status(tmp_path, monkeypatch):
    """Review of the fix (6fb778accc): the places the link leaves without a placeholder are said where
    the person looks, the sandbox status, not only in a log: an agent can create them inside."""
    from plugins.blackbox.shields.files.sandbox.platform import linux as linux_sandbox
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe
    home = tmp_path.resolve() / "home"
    target = home / "stow" / "config"
    target.mkdir(parents=True)
    (home / ".config").symlink_to(target)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    folders, files, globs = persistence_places.startup_places(str(home), system="linux")
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True, startup=(folders, files, globs))
    state = tmp_path / "state"
    state.mkdir()
    placeholders.ensure(places, str(home), state / placeholders.MANIFEST)
    assert not any(path.is_dir() for path in target.iterdir()), "nothing made in the link's target"
    monkeypatch.setattr(probe, "layers", lambda: [{"layer": "files", "enforced": "yes"}])
    row = next(row for row in linux_sandbox.layers(state) if row["layer"] == "startup-placeholders")
    assert row["enforced"] == "no" and "~/.config/" in row["note"], row
