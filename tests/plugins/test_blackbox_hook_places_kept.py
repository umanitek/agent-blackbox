"""The persistence places the hooks read are worked out once, and again only when something they
depend on changed, with no time window (BB-147).

``kernel.persistence_places.hook_places`` resolved about 240 places (``os.path.realpath`` each) on
every call: 60-140 ms on a Mac, paid by a write that hit a persistence place and by each of the
three guard readings built from it whenever their 5 s keep ran out, so an agent working slower
than that paid it on nearly every call. The hot-path check must be microsecond-fast. Now the
reading is kept, together with what it read from the disk, and a call only checks that record.
A change that moves a place (a new link, a link pointed elsewhere, a new Hermes profile, an
environment.d file that moves ``$XDG_CONFIG_HOME``, Homebrew installed) is seen on the next call.
"""

from __future__ import annotations

import os
import sys
import time
import traceback

import pytest

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.kernel.persistence_places import xdg_homes

#: A second reading with nothing changed is checked, not worked out: far under this.
KEPT_READING_SECONDS = 0.02


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve() / "home"
    (real / ".hermes").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)
    # The machine's own files too: GitHub's Ubuntu sets XDG_CONFIG_HOME in 99-environment.conf, which rightly wins over 10-x.conf.
    monkeypatch.setattr(xdg_homes, "SYSTEM_ENVIRONMENT_D", ())
    return real


def _plugins_own(filename: str) -> bool:
    """A call from the plugin's own code (the test suite's home guard in ``devtools`` resolves what it sees opened)."""
    path = filename.replace(os.sep, "/")
    return "plugins/blackbox/" in path and "/devtools/" not in path


def _starts(home) -> set[str]:
    return set(persistence_places.hook_places(str(home)).starts)


def test_a_second_reading_with_nothing_changed_resolves_no_place_again(home, monkeypatch):
    first = persistence_places.hook_places(str(home))
    assert len(first.starts) > 150   # the real size: every OS's places, both spellings
    resolved = []
    real = os.path.realpath

    def counted(path, **kw):
        if _plugins_own(traceback.extract_stack(limit=2)[0].filename):
            resolved.append(path)
        return real(path, **kw)
    monkeypatch.setattr(os.path, "realpath", counted)
    started = time.perf_counter()
    again = persistence_places.hook_places(str(home))
    took = time.perf_counter() - started
    assert again == first
    assert resolved == [], f"{len(resolved)} places resolved again"
    assert took < KEPT_READING_SECONDS, f"{took * 1000:.1f} ms"


def test_a_folder_that_becomes_a_link_moves_its_places_on_the_next_call(home, tmp_path):
    _starts(home)
    elsewhere = tmp_path.resolve() / "dotfiles"
    (elsewhere / "autostart").mkdir(parents=True)
    os.symlink(elsewhere, home / ".config")
    assert str(elsewhere / "autostart") in _starts(home)


def test_a_link_pointed_elsewhere_through_a_folder_off_both_paths_is_seen(home, tmp_path):
    hop, first, second = (tmp_path.resolve() / name for name in ("hop", "first", "second"))
    for folder in (hop, first / "autostart", second / "autostart"):
        folder.mkdir(parents=True)
    os.symlink(hop / "link", home / ".config")
    os.symlink(first, hop / "link")   # ~/.config -> hop/link -> first
    assert str(first / "autostart") in _starts(home)
    os.unlink(hop / "link")
    os.symlink(second, hop / "link")   # only the hop folder changed
    starts = _starts(home)
    assert str(second / "autostart") in starts and str(first / "autostart") not in starts


def test_a_new_hermes_profile_adds_its_plugin_folder_on_the_next_call(home):
    plugins = home / ".hermes" / "profiles" / "work" / "plugins"
    assert str(plugins) not in _starts(home)
    plugins.mkdir(parents=True)
    assert str(plugins) in _starts(home)


def test_an_environment_d_file_that_moves_the_config_folder_is_read_again(home, tmp_path):
    moved = tmp_path.resolve() / "moved-config"
    conf = home / ".config" / "environment.d"
    conf.mkdir(parents=True)
    (conf / "10-x.conf").write_text("# nothing yet\n", encoding="utf-8")
    assert str(moved / "autostart") not in _starts(home)
    (conf / "10-x.conf").write_text(f"XDG_CONFIG_HOME={moved}\n", encoding="utf-8")   # same folder entries, new content
    assert str(moved / "autostart") in _starts(home)


def test_homebrew_installed_in_a_prefix_adds_its_program_folders(home, tmp_path):
    prefix = tmp_path.resolve() / "brew"
    (prefix / "bin").mkdir(parents=True)
    assert persistence_places.hook_places(str(home), (str(prefix),)).programs == ()
    (prefix / "bin" / "brew").write_text("#!/bin/sh\n", encoding="utf-8")
    assert str(prefix / "Cellar") in persistence_places.hook_places(str(home), (str(prefix),)).programs


def test_another_home_is_its_own_reading(home, tmp_path):
    other = tmp_path.resolve() / "other"
    other.mkdir()
    assert str(other / ".zshrc") in _starts(other) and str(home / ".zshrc") not in _starts(other)


def test_every_disk_read_of_the_reading_is_in_its_record(home, tmp_path, monkeypatch):
    """The drift guard: a place list that starts reading the disk somewhere new (an existence check,
    a folder listing, a file) without recording it would keep a stale reading for good."""
    from plugins.blackbox.kernel.persistence_places import real_places, xdg_homes
    conf = home / ".config" / "environment.d"
    conf.mkdir(parents=True)
    (conf / "10-x.conf").write_text("A=1\n", encoding="utf-8")
    (home / ".hermes" / "profiles" / "work" / "plugins").mkdir(parents=True)
    reads: list[tuple[str, str]] = []

    def spied(kind, real):
        def read(path, *args, **kwargs):
            caller = traceback.extract_stack(limit=2)[0].filename
            if _plugins_own(caller) and not caller.endswith("real_places.py"):
                reads.append((kind, os.fspath(path)))
            return real(path, *args, **kwargs)
        return read
    import glob as glob_module
    monkeypatch.setattr(os.path, "isdir", spied("entry", os.path.isdir))
    monkeypatch.setattr(os.path, "exists", spied("entry", os.path.exists))
    monkeypatch.setattr(os.path, "realpath", spied("entry", os.path.realpath))
    monkeypatch.setattr(glob_module, "glob", spied("listing", glob_module.glob))
    monkeypatch.setattr(xdg_homes, "read_small_text", spied("file", xdg_homes.read_small_text))
    seen = real_places.Consulted()
    persistence_places._hook_places_now(str(home), persistence_places.HOMEBREW_PREFIXES, seen)
    assert reads and seen.whole

    def looked_up(path: str) -> bool:
        """The lookup of *path* is in the record: its own entry, or a missing entry on its way."""
        for spelling in {os.path.normpath(path), os.path.realpath(path)}:
            probe = spelling
            while probe != os.sep:
                stamp = seen.stamps.get((real_places.ENTRY, probe), "absent")
                if probe == spelling and stamp != "absent":
                    return True
                if stamp is None:
                    return True   # recorded as missing: the lookup goes no further
                probe = os.path.dirname(probe)
        return False
    missing = []
    for kind, path in reads:
        if kind == "file":
            ok = (real_places.CONTENT, os.path.normpath(path)) in seen.stamps
        elif kind == "listing":
            folder = os.path.dirname(path.split("*", 1)[0] + "x")
            listed = {os.path.dirname(path) for kind_, path in seen.stamps if kind_ == real_places.LISTING}
            ok = bool({folder, os.path.realpath(folder)} & listed) or looked_up(folder)
        else:
            ok = looked_up(path)
        if not ok:
            missing.append((kind, path))
    assert not missing, f"read but not recorded: {missing[:10]}"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS's automounted home map is macOS's")
def test_on_macos_a_prefix_in_the_automounted_home_map_is_never_looked_up(home):
    """``/home`` is macOS's automounted home map: a lookup of a missing name there waits on automountd
    (86 ms measured, every time), which alone cost most of a reading through Linuxbrew's prefix."""
    from plugins.blackbox.kernel.persistence_places import real_places
    seen = real_places.Consulted()
    places = persistence_places._hook_places_now(str(home), ("/home/linuxbrew/.linuxbrew",), seen)
    assert places.programs == ()
    assert not [path for _kind, path in seen.stamps if real_places.automounted(path)]
