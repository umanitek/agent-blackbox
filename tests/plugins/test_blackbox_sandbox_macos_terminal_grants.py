"""The terminal's privacy grants an agent inherits, said once per agent (``sandbox/terminal_grants.py``,
``platform/macos/launch/grants.py``; LOOP-007, DOM-007 N1.16 / N5.4 / N8; the live round M2: synthetic
input escapes only when the terminal holds Accessibility). A warning only: nothing changes by default.

On the founder's Mac no preflight runs (LES-120): the launcher step runs a stand-in check. LIVE
(BLACKBOX_LIVE_PROBES=1, a macOS VM) runs the real one.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from plugins.blackbox.shields.files import alerts
from plugins.blackbox.shields.files.sandbox import terminal_grants
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import disclaim, grants
from tests.waiting import wait_until

LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="asks the privacy service: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
#: The stand-in check: records what it was handed, as the real one records the grants: written aside and
#: swapped in by rename, so a reader that sees the record never sees it half-written.
STAND_IN = ("import os, sys\n"
            "temporary = sys.argv[1] + '.' + str(os.getpid()) + '.tmp'\n"
            "with open(temporary, 'w', encoding='utf-8') as out:\n"
            "    out.write('Terminal\\taccessibility ' + ('screen-off' if sys.argv[2] == '1' else '') + '\\n')\n"
            "os.replace(temporary, sys.argv[1])\n")


def _launch(tmp_path, profile: str, text: str = "(version 1)", code: str = STAND_IN) -> str:
    """Runs the launcher step for *profile* (under ``<tmp>/sandbox``) and returns the record's path."""
    d = tmp_path / "sandbox"
    d.mkdir(exist_ok=True)
    script = f'p="$1"; d="$2"; t="$3"\n{grants.grants_script(sys.executable, code)}'
    subprocess.run(["/bin/sh", "-c", script, "sh", str(d / profile), str(d), text], check=True, timeout=30)
    return str(d / terminal_grants.FOLDER)


@pytest.mark.parametrize(("profile", "agent"), [("profiles/codex.sb", "codex"), ("profiles/claude-code/0a1b.sb", "claude-code"),
                                               ("profiles/codex.once.sb", "codex"), ("agents.sb", "agents")])
def test_each_agent_gets_its_own_record_in_the_background(tmp_path, profile, agent):
    folder = _launch(tmp_path, profile)
    record = os.path.join(folder, agent)
    wait_until(lambda: os.path.exists(record) and open(record, encoding="utf-8").read().endswith("\n"), what=record)
    assert open(record, encoding="utf-8").read() == "Terminal\taccessibility \n"


def test_a_disclaimed_agent_is_never_checked(tmp_path):
    """Started on its own responsibility, it holds none of the terminal's grants."""
    folder = _launch(tmp_path, "profiles/codex.sb", f"(version 1)\n{disclaim.DISCLAIM_MARK}")
    _launch(tmp_path, "profiles/gemini-cli.sb")   # a run that does write: the first one had its chance
    wait_until(lambda: os.path.exists(os.path.join(folder, "gemini-cli")))
    assert not os.path.exists(os.path.join(folder, "codex"))


def test_with_the_screen_refused_the_check_is_told_so(tmp_path):
    folder = _launch(tmp_path, "profiles/codex.sb", f"(version 1)\n(deny mach-lookup {grants.SCREEN_RULE})")
    wait_until(lambda: os.path.exists(os.path.join(folder, "codex")))
    assert "screen-off" in open(os.path.join(folder, "codex"), encoding="utf-8").read()


def test_an_agent_is_checked_at_most_once_an_hour(tmp_path):
    folder = _launch(tmp_path, "profiles/codex.sb")
    record = os.path.join(folder, "codex")
    wait_until(lambda: os.path.exists(record))
    open(record, "w", encoding="utf-8").write("kept\t\n")
    _launch(tmp_path, "profiles/gemini-cli.sb")
    _launch(tmp_path, "profiles/codex.sb")
    wait_until(lambda: os.path.exists(os.path.join(folder, "gemini-cli")))
    assert open(record, encoding="utf-8").read() == "kept\t\n", "fresh: not checked again"
    old = time.time() - (grants.RECHECK_MINUTES + 5) * 60
    os.utime(record, (old, old))
    _launch(tmp_path, "profiles/codex.sb")
    wait_until(lambda: open(record, encoding="utf-8").read().startswith("Terminal"), what="checked again")


def test_one_alert_per_agent_names_the_grant_the_terminal_and_the_settings_that_stop_it(tmp_path, monkeypatch):
    folder = tmp_path / terminal_grants.FOLDER
    folder.mkdir()
    (folder / "codex").write_text("iTerm2\taccessibility screen-recording\n", encoding="utf-8")
    (folder / "claude-code").write_text("Terminal\tfull-disk-access\n", encoding="utf-8")
    (folder / "gemini-cli").write_text("Terminal\t\n", encoding="utf-8")   # holds nothing: said nothing
    (folder / "Bad Name").write_text("Terminal\taccessibility\n", encoding="utf-8")
    monkeypatch.setattr(terminal_grants.layout, "home", lambda: tmp_path)
    found = {row["agent"]: row for row in alerts.alerts() if row["kind"] == "terminal-grants"}   # the feed the notifier reads
    assert sorted(found) == ["claude-code", "codex"]
    codex = found["codex"]
    assert codex["key"] == "terminal-grants:codex:accessibility+screen-recording" and codex["severity"] == "medium"
    assert "inherits Accessibility and Screen Recording from iTerm2" in codex["text"]
    assert "Using the screen" in codex["text"] and "privacy permissions" in codex["text"]
    assert "Full Disk Access" in found["claude-code"]["text"] and "Using the screen" not in found["claude-code"]["text"]


def test_each_setting_is_named_once_when_screen_grants_and_full_disk_access_are_both_held(tmp_path, monkeypatch):
    """The wording nit on 6fb31c56b6: both kinds held named "Your terminal's privacy permissions" twice."""
    folder = tmp_path / terminal_grants.FOLDER
    folder.mkdir()
    (folder / "codex").write_text("Terminal\taccessibility full-disk-access\n", encoding="utf-8")
    monkeypatch.setattr(terminal_grants.layout, "home", lambda: tmp_path)
    text = next(row["text"] for row in alerts.alerts() if row["kind"] == "terminal-grants")
    assert text.count("Your terminal's privacy permissions") == 1 and text.count("Using the screen") == 1, text


@LIVE
def test_live_the_real_check_records_what_the_terminal_holds(tmp_path):
    folder = _launch(tmp_path, "profiles/codex.sb", code=grants.CODE)
    record = os.path.join(folder, "codex")
    wait_until(lambda: os.path.exists(record), timeout=30)
    terminal, _, held = open(record, encoding="utf-8").read().strip().partition("\t")
    print("terminal:", terminal, "held:", held)   # read beside the VM's grants (LES-259)
    assert terminal and set(held.split()) <= set(terminal_grants.GRANTS)
