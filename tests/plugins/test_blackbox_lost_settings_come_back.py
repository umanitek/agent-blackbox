"""Settings another program lost are kept, stand in, and are put back together with Blackbox's entry (DEC-424's watch;
``kernel.config_values.saved_entry``, ``attach.hermes_homes``).

Review of 2026-12-28: a program wrote a valid ``config.yaml`` that named Blackbox nowhere. Five seconds later Blackbox ran on
its defaults (Audit, the person's folders open), the next read wrote "no settings" over the only copy, and the watch put back
the line that loads Blackbox, alone, while its finding said "Blackbox put it back". Contract:

* the kept copy is never replaced by an empty one; where the line that loads Blackbox is gone too, that copy stands in;
* whatever puts that line back puts the settings back with it, in the main Hermes home, whose settings they are;
* with no copy kept, the finding says the settings are lost and that the defaults apply;
* a person who takes out the settings alone is believed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

attach = load_blackbox("attach")
audit = load_blackbox("audit")
entry_reports = load_blackbox("dashboard.background.entry_reports")
plugin_copy = load_blackbox("attach.plugin_copy")
rescan = load_blackbox("attach.rescan")
saved_entry = load_blackbox("kernel.config_values.saved_entry")
entry_snapshot = load_blackbox("kernel.config_values.entry_snapshot")
settings = load_blackbox("kernel.settings")
yaml_files = load_blackbox("kernel.yaml_files")

MINE = {"mode": "block", "auto_attach": True, "protected_paths": ["~/Private/**"]}
WHOLE = {"model": "mine", "plugins": {"enabled": ["other", "blackbox"], "entries": {"blackbox": MINE, "other": {"a": 1}}}}
LOST = {"model": "theirs", "plugins": {"enabled": ["other"]}}


@pytest.fixture
def config(tmp_path, monkeypatch):
    home = tmp_path / ".hermes"
    (home / "blackbox").mkdir(parents=True)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", home), ("BLACKBOX_HOME", home / "blackbox")):
        monkeypatch.setenv(name, str(value))
    for name in ("BLACKBOX_AUTO_ATTACH", "BLACKBOX_MODE", "HERMES_MANAGED_DIR"):
        monkeypatch.delenv(name, raising=False)
    source = tmp_path / "source"
    source.mkdir()
    (source / "__init__.py").write_text("# Blackbox\n", encoding="utf-8")
    monkeypatch.setattr(plugin_copy, "_plugin_source_dir", lambda: source)
    monkeypatch.setattr(saved_entry, "BEING_WRITTEN_SECONDS", 0.0)   # the file was left alone since: no writer is at it
    saved_entry.forget()
    attach.entry_watch.WATCH.reset()
    config = home / "config.yaml"
    _write(config, WHOLE)
    _sweep()
    assert not _said()
    yield config
    saved_entry.forget()
    attach.entry_watch.WATCH.reset()


def _write(config: Path, data: dict) -> None:
    config.write_text(json.dumps(data), encoding="utf-8")   # JSON is YAML


def _held(config: Path) -> dict:
    return json.loads(json.dumps(yaml_files.load_for_edit(config)))


def _sweep() -> None:
    rescan.AgentRescan(stopped=lambda: False, report=entry_reports.record).once()


def _said() -> list:
    return [row["evidence"] for row in audit.read_findings(limit=20) if row["identifier"] == attach.entry_watch.ENTRY_LOST_ID]


def _snapshot() -> Path:
    return entry_snapshot._path()


@pytest.mark.parametrize("left", [LOST, None], ids=["without Blackbox", "the file gone"])
@pytest.mark.parametrize("read_first", [True, False], ids=["read, then looked at", "looked at first"])
@pytest.mark.parametrize("new_process", [True, False], ids=["a new process", "the same process"])
def test_settings_lost_with_the_entry_stand_in_and_come_back_with_it(config, left, read_first, new_process):
    kept = _snapshot().read_bytes()
    _write(config, left) if left else config.unlink()
    if new_process:
        saved_entry.forget()
    if read_first:
        assert saved_entry.read() == MINE and saved_entry.problem()
        assert _snapshot().read_bytes() == kept
    _sweep()
    held = _held(config)
    assert held["plugins"]["entries"]["blackbox"] == MINE and "blackbox" in held["plugins"]["enabled"]
    assert left is None or (held["model"] == "theirs" and "other" in held["plugins"]["enabled"])
    assert saved_entry.read() == MINE and not saved_entry.problem()
    [evidence] = _said()
    assert "put it back" in evidence and "settings" in evidence and "defaults" not in evidence


@pytest.mark.parametrize("had_settings", [True, False])
def test_with_no_copy_kept_the_finding_says_the_settings_are_lost(config, had_settings):
    if had_settings:
        _snapshot().unlink()
    else:   # read before, and the person had none
        _snapshot().write_text(json.dumps({"key": None, "of": str(config), "entry": {}}), encoding="utf-8")
    saved_entry.forget()
    _write(config, LOST)
    _sweep()
    held = _held(config)
    assert "blackbox" in held["plugins"]["enabled"] and "entries" not in held["plugins"]
    [evidence] = _said()
    assert ("no copy" in evidence and "defaults" in evidence) is had_settings


def test_a_person_who_takes_out_the_settings_alone_is_believed_and_the_copy_stays(config):
    kept = _snapshot().read_bytes()
    _write(config, {"plugins": {"enabled": ["blackbox"]}})
    assert saved_entry.read() == {} and not saved_entry.problem()
    _sweep()
    assert not _said() and "entries" not in _held(config)["plugins"] and _snapshot().read_bytes() == kept


def test_a_setting_saved_before_the_entry_is_back_does_not_lose_the_others(config):
    _write(config, LOST)
    assert settings.write_settings({"mode": "audit"})["ok"]
    saved = _held(config)["plugins"]["entries"]["blackbox"]
    assert saved["mode"] == "audit" and saved["protected_paths"] == MINE["protected_paths"] and saved["auto_attach"] is True


def test_another_hermes_profile_is_never_given_the_main_homes_settings(config):
    profile = config.parent / "profiles" / "work"
    profile.mkdir(parents=True)
    _write(profile / "config.yaml", LOST)
    assert attach.attach_hermes(profile)["ok"]
    assert "entries" not in _held(profile / "config.yaml")["plugins"]
