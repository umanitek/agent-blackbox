"""The guard's place readings are kept with no time window: a place that appears is matched at once,
and one action reads one snapshot (BB-147).

``detection.paths.guard_places.Kept`` kept each reading (the places, the real files a wildcard place
stands for, one matching expression) for 5 s. A place that appeared inside that window (a folder
turned into a link to elsewhere, a new Hermes profile) was matched by its new real spelling only
after the window ran out, so a write there in those seconds went unjudged. Now every reading built
from the persistence places keeps the stamps of what it read (``kernel.persistence_places.real_places``)
and is checked once per action.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.detection.paths import guard_places
from plugins.blackbox.kernel.persistence_places import real_places


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve() / "home"
    (real / ".hermes").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)
    return real


def _reaches(scope: str, path) -> bool:
    with guard_places.judging(scope):
        return guard_places.reaches(str(path))


def test_a_folder_turned_into_a_link_is_matched_by_its_new_real_spelling_at_once(home, tmp_path):
    elsewhere = tmp_path.resolve() / "dotfiles"
    target = elsewhere / "autostart" / "start.desktop"
    assert not _reaches(guard_places.STARTS, target)
    target.parent.mkdir(parents=True)
    os.symlink(elsewhere, home / ".config")
    assert _reaches(guard_places.STARTS, target)   # no wait for a keep to run out


def test_a_new_hermes_profile_is_guarded_at_once(home):
    profile = home / ".hermes" / "profiles" / "work"
    assert not _reaches(guard_places.STARTS, profile)
    (profile / "plugins").mkdir(parents=True)
    assert _reaches(guard_places.STARTS, profile)   # a folder that holds the new plugin folder


def _stamps_taken(monkeypatch, words: list[str]) -> int:
    """How many stamps of the disk one action checking every one of *words* takes."""
    taken, stamp = [0], real_places._stamp_now

    def counted(*args, **kwargs):
        taken[0] += 1
        return stamp(*args, **kwargs)
    monkeypatch.setattr(real_places, "_stamp_now", counted)
    with guard_places.judging(guard_places.STARTS):
        assert not any(guard_places.reaches(word) for word in words)
    monkeypatch.setattr(real_places, "_stamp_now", stamp)
    return taken[0]


def test_one_actions_word_checks_read_one_snapshot(home, monkeypatch):
    """An action of 200 words takes the stamps an action of one word takes: the reading is checked once per action,
    never once per word. WHY a count, not a time: the word checks cost about 60 us each in CPU, and a loaded bench ran
    them several times slower in CPU time as well (52.7 ms on the wall clock, 62-69 ms of CPU against a 50 ms bound,
    for 12 ms alone), while the count does not move with the machine; without the snapshot it grows with every word."""
    words = [str(home / "project" / f"file-{n}.txt") for n in range(200)]
    _reaches(guard_places.STARTS, words[0])
    one = _stamps_taken(monkeypatch, words[:1])
    assert one and _stamps_taken(monkeypatch, words) == one
