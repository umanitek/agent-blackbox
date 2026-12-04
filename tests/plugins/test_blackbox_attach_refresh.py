"""An agent home's plugin copy is current only when its CONTENT equals the source's.

Found on a packaged install (2026-12-04): an update replaced the engine's files, but each
Hermes home kept the old plugin copy. The staleness check compared the version (unchanged
between commits) and file dates — and a packaged engine's files carry their commit time, which
is older than the install they replace. So the copy read "not stale" and was never refreshed.
Now a copy records the content fingerprint it was made with, and ``blackbox attach --refresh``
re-reads both trees and exits non-zero unless every copy matches.
"""

import argparse
import os

import pytest

from _blackbox_loader import load_blackbox

attach = load_blackbox("attach")
plugin_copy = load_blackbox("attach.plugin_copy")
constants = load_blackbox("kernel.constants")

LONG_AGO = (1000, 1000)


def _write_source(src, engine_code: str) -> None:
    (src / "kernel").mkdir(parents=True, exist_ok=True)
    (src / "__init__.py").write_text("", encoding="utf-8")
    (src / "kernel" / "constants.py").write_text(f'__version__ = "{constants.__version__}"\n', encoding="utf-8")
    (src / "engine.py").write_text(engine_code, encoding="utf-8")
    for path in src.rglob("*"):   # a packaged engine: every file dated at its commit, long before the install
        os.utime(path, LONG_AGO)


@pytest.fixture
def updated_engine(tmp_path, monkeypatch):
    """A Hermes home attached from one engine build, then the engine replaced by a newer build
    of the SAME version whose files are OLDER than the home's copy. Returns (source, home)."""
    src = tmp_path / "engine" / "plugins" / "blackbox"
    home = tmp_path / "hermes"
    home.mkdir()
    monkeypatch.setattr(plugin_copy, "_plugin_source_dir", lambda: src)
    _write_source(src, "BUILD = 'old'\n")
    assert attach.attach_hermes(home)["copied"] is True
    _write_source(src, "BUILD = 'new'\n")
    return src, home


def _installed_code(home) -> str:
    return (home / "plugins" / "blackbox" / "engine.py").read_text(encoding="utf-8")


def test_a_code_only_update_with_older_file_dates_is_copied_into_the_home(updated_engine):
    _src, home = updated_engine

    report = attach.attach_hermes(home)

    assert report["copied"] is True
    assert _installed_code(home) == "BUILD = 'new'\n"
    assert attach.attach_hermes(home)["copied"] is False   # and then it is current


def test_a_source_file_touched_without_a_change_does_not_recopy(updated_engine):
    src, home = updated_engine
    attach.attach_hermes(home)
    os.utime(src / "engine.py", None)   # now: newer than the copy, same bytes

    assert attach.attach_hermes(home)["copied"] is False


def test_refresh_replaces_a_stale_copy_and_says_it_matches(updated_engine):
    src, home = updated_engine

    report = attach.refresh_hermes(home)

    assert (report["ok"], report["copied"], report["matches"]) == (True, True, True)
    assert report["source"] == str(src)
    assert _installed_code(home) == "BUILD = 'new'\n"
    assert attach.refresh_hermes(home)["copied"] is False


def test_refresh_reads_the_copy_itself_not_what_it_recorded(updated_engine):
    """A copy whose file changed after it was made (a half-written update) is replaced, though
    the fingerprint it recorded still equals the source's."""
    _src, home = updated_engine
    attach.refresh_hermes(home)
    (home / "plugins" / "blackbox" / "engine.py").write_text("BUILD = 'half'\n", encoding="utf-8")

    report = attach.refresh_hermes(home)

    assert (report["copied"], report["matches"]) == (True, True)
    assert _installed_code(home) == "BUILD = 'new'\n"


def test_refresh_never_adds_blackbox_to_a_home_without_a_copy(updated_engine, tmp_path):
    other = tmp_path / "other-home"
    other.mkdir()

    report = attach.refresh_hermes(other)

    assert report["ok"] is False and report["error"]
    assert not (other / "plugins").exists()


def _refresh_command(*homes) -> int:
    return attach.cmd_attach(argparse.Namespace(
        attach_homes=[str(home) for home in homes], attach_every_agent=False, dry_run=False, refresh_copies=True,
        hermes_only=False, openclaw_only=False, attach_new_agents=None))


def test_the_refresh_command_exits_zero_only_when_the_copy_matches(updated_engine, monkeypatch, capsys):
    _src, home = updated_engine
    monkeypatch.setattr(plugin_copy, "copy_plugin_tree", lambda _src, _dest: None)   # a copy that changes nothing

    assert _refresh_command(home) == 1
    assert "does not match" in capsys.readouterr().out
    assert _installed_code(home) == "BUILD = 'old'\n"

    monkeypatch.undo()
    monkeypatch.setattr(plugin_copy, "_plugin_source_dir", lambda: _src)
    assert _refresh_command(home) == 0
    assert _installed_code(home) == "BUILD = 'new'\n"
