"""Hermes' plugin folders are closed on Linux even when they do not exist yet (security finding,
HIGH; the kernel list is persistence_places.hermes_plugins).

Hermes imports plugin code from ``<hermes>/plugins`` (and each profile's) outside any sandbox, in
Blackbox's process. The Linux launcher closes a place by mounting over it, which needs something to
cover: a MISSING plugins folder could be created from inside the sandbox and its plugin imported.
Blackbox makes each missing one empty first (an empty plugins folder loads nothing), and the policy
then closes it read-only.

Contracts: the root's, the profile in use's and every existing profile's plugins folder is made when
missing and recorded (the uninstall takes back the still-empty ones); the policy names each one
``ro``; nothing is made for a profile that does not exist.
"""

from __future__ import annotations

from plugins.blackbox.kernel import constants
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders, profile

RUNTIME = "/run/user/1000"


def test_every_missing_hermes_plugins_folder_is_made_empty_and_closed(tmp_path, monkeypatch):
    home = tmp_path / "home"
    root = home / ".hermes"
    (root / "profiles" / "work").mkdir(parents=True)
    (root / "profiles" / "play" / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root / "profiles" / "work")
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True)
    made = placeholders.ensure(places, str(home), tmp_path / "m.json")
    for folder in (root / "plugins", root / "profiles" / "work" / "plugins"):
        assert str(folder) in made and folder.is_dir() and not any(folder.iterdir()), folder
    assert not (root / "profiles" / "ghost").exists(), "no profile is made"
    gone = placeholders.remove(tmp_path / "m.json", str(home))   # taken back only below the person's home (G21.2)
    assert str(root / "plugins") in gone and (root / "profiles" / "play" / "plugins").is_dir(), "the person's own stays"


def test_the_linux_policy_closes_the_hermes_plugins_folders(tmp_path, monkeypatch):
    from plugins.blackbox.kernel.persistence_places import hermes_plugins
    root = tmp_path / "home" / ".hermes"
    (root / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root)
    places = build([], [], hermes_plugins.folders(), str(tmp_path / "canary"), is_folder=lambda _path: True,
                   no_write_globs=hermes_plugins.globs())
    lines = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME).splitlines()
    assert f"ro {root}/plugins" in lines, lines
    assert any(line == f"ro-glob {root}/profiles/*/plugins" for line in lines), lines


def test_the_folders_above_a_plugins_folder_are_pinned_so_it_can_not_be_moved_aside(tmp_path, monkeypatch):
    """Reviewer: a bind mount moves with its parent, so `mv ~/.hermes/profiles/work aside` and a new
    plugins/ inside would escape. Every folder above a closed place is pinned (a mount of its own:
    a rename fails with EBUSY), as the sandbox builds its places (own_places.holders)."""
    from plugins.blackbox.kernel.persistence_places import hermes_plugins
    from plugins.blackbox.shields.files.sandbox import own_places
    home = tmp_path / "home"
    root = home / ".hermes"
    (root / "profiles" / "work" / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root / "profiles" / "work")
    folders = hermes_plugins.folders()
    places = build([], [], folders, str(tmp_path / "canary"), is_folder=lambda _path: True, keep_in_place=own_places.holders(folders))
    lines = profile.render(places, home=str(home), runtime=RUNTIME).splitlines()
    for folder in (root / "profiles" / "work", root / "profiles", root):
        assert f"pin {folder}" in lines, (folder, [line for line in lines if line.startswith("pin")])


def test_no_new_profile_can_be_made_inside_the_sandbox_and_existing_ones_stay_writable(tmp_path, monkeypatch):
    """BB-LINUX-077 (the Linux tester's cycle 5): the plugin-folder glob expands when the agent
    starts, so a profile made AFTER held a writable ``plugins`` folder. ``profiles/`` is now made if
    missing and closed read-only (no new entry), and each existing profile is pinned writable under
    it (Hermes keeps its state there) — only for a launcher whose probe reads ``pin-writable``."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe as launcher_probe
    home = tmp_path / "home"
    root = home / ".hermes"
    (root / "profiles" / "work").mkdir(parents=True)
    (root / "profiles" / "linked").symlink_to(tmp_path)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root / "profiles" / "work")
    monkeypatch.setattr(launcher_probe, "probe", lambda *args, **kwargs: {"pin_writable": True})
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True)
    lines = profile.render(places, home=str(home), runtime=RUNTIME).splitlines()
    assert f"ro {root}/profiles" in lines
    assert f"pin-writable {root}/profiles/work" in lines and not any("profiles/linked" in line for line in lines if line.startswith("pin-writable"))
    monkeypatch.setattr(launcher_probe, "probe", lambda *args, **kwargs: {})
    lines = profile.render(places, home=str(home), runtime=RUNTIME).splitlines()
    assert f"ro {root}/profiles" not in lines and not any(line.startswith("pin-writable") for line in lines), \
        "an older launcher is never handed a line it refuses"


def test_a_missing_profiles_folder_is_made_so_it_can_be_closed(tmp_path, monkeypatch):
    home = tmp_path / "home"
    root = home / ".hermes"
    root.mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root)
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True)
    made = placeholders.ensure(places, str(home), tmp_path / "m.json")
    assert str(root / "profiles") in made and (root / "profiles").is_dir() and not any((root / "profiles").iterdir())


def test_the_launcher_remakes_the_hermes_profiles_folders_at_every_start(tmp_path, monkeypatch):
    """The merge of the placeholder and Hermes-plugins lines: profiles/ and each existing profile's
    plugins folder reach the launcher's every-start placeholders, so one deleted after the last sync
    is made again before the agent runs (BB-LINUX-PENDING-7649fb, for Hermes' code folders)."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe as launcher_probe
    home = tmp_path / "home"
    root = home / ".hermes"
    (root / "profiles" / "work" / "plugins").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    monkeypatch.setattr(constants, "hermes_home", lambda: root / "profiles" / "work")
    monkeypatch.setattr(launcher_probe, "probe", lambda *args, **kwargs: {"placeholders": True, "pin_writable": True})
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True)
    lines = profile.render(places, home=str(home), runtime=RUNTIME).splitlines()
    for folder in (root / "profiles", root / "profiles" / "work" / "plugins", root / "plugins"):
        assert f"placeholder-dir {folder}" in lines, folder
