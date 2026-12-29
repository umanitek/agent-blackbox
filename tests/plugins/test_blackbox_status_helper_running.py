"""`blackbox status` says "installed, but not running" when the helper is installed but stopped (BB-225).

The service definition being in place is not the helper running; status_text read only the file and always said
"installed", so a stopped helper (protection off) looked the same as a working one (red on 59837c0dca). The
running probe is faked here — no live service is started on this machine; the per-OS probe
(``system_helper.running``) is read-only and tested on its own OS.
"""

from __future__ import annotations

from plugins.blackbox.kernel import system_helper


def test_installed_but_stopped_says_not_running(monkeypatch):
    """THE FIX: installed, and the running probe confidently says it is stopped -> the line says so."""
    monkeypatch.setattr(system_helper, "installed", lambda: True)
    monkeypatch.setattr(system_helper, "running", lambda: False, raising=False)
    assert system_helper.status_text("linux") == "installed, but not running"


def test_installed_and_running_says_installed(monkeypatch):
    monkeypatch.setattr(system_helper, "installed", lambda: True)
    monkeypatch.setattr(system_helper, "running", lambda: True, raising=False)
    assert system_helper.status_text("linux") == "installed"


def test_installed_but_running_unknown_stays_installed(monkeypatch):
    """An uncertain probe (None: no query tool, or the read was refused) does not cry "not running"."""
    monkeypatch.setattr(system_helper, "installed", lambda: True)
    monkeypatch.setattr(system_helper, "running", lambda: None, raising=False)
    assert system_helper.status_text("linux") == "installed"


def test_not_installed_lines_are_unchanged(monkeypatch):
    monkeypatch.setattr(system_helper, "installed", lambda: False)
    monkeypatch.setattr(system_helper, "skipped_on_purpose", lambda: False)
    assert system_helper.status_text("linux") == "not installed"
    assert system_helper.status_text("win32") == ""
    monkeypatch.setattr(system_helper, "skipped_on_purpose", lambda: True)
    assert system_helper.status_text("linux") == "not installed (skipped on purpose)"
