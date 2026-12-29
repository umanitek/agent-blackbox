"""A Blackbox installed without its system protection helper on purpose (a test's BLACKBOX_SYSTEM_PROTECTION=no) says so
on Network Shield's card, never only "not installed" (the installer leaves ``system-protection-skipped`` in Blackbox's home)."""

from __future__ import annotations

from plugins.blackbox.kernel import system_helper
from plugins.blackbox.shields.network import status


def test_the_card_says_the_helper_was_skipped_on_purpose(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    monkeypatch.setattr(status.helper, "installed", lambda: False)
    assert status._helper_section({}).rows[0].text == "System protection helper not installed"
    (tmp_path / system_helper.SKIPPED_MARK).touch()
    row = status._helper_section({}).rows[0]
    assert row.text == "System protection helper not installed (skipped on purpose)" and "on purpose" in row.sub


def test_blackbox_status_says_the_helper_was_skipped_on_purpose(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    monkeypatch.setattr(system_helper, "installed", lambda: False)
    assert system_helper.status_text("darwin") == "not installed"
    assert system_helper.status_text("win32") == "", "a system whose installs carry no helper says nothing"
    (tmp_path / system_helper.SKIPPED_MARK).touch()
    assert system_helper.status_text("darwin") == "not installed (skipped on purpose)"
    monkeypatch.setattr(system_helper, "installed", lambda: True)
    monkeypatch.setattr(system_helper, "running", lambda: True)   # never this machine's own helper
    assert system_helper.status_text("darwin") == "installed"
