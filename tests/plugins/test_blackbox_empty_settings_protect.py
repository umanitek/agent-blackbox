"""A settings file that holds nothing, or can not be parsed, is could-not-tell: never "nothing is protected".

2026-12-28, on macOS and Linux: while ``~/.hermes/config.yaml`` was empty for 0.6 s (a program rewriting it in place), an
agent's hook let ``cat`` of a protected file run, six of six, without a word. An empty file is valid YAML, so it was read as
"Blackbox has no settings": Audit, nothing protected. The settings read last (kept in Blackbox's folder) stand in; with none
kept, an action is refused before it runs.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from _blackbox_long_installed import long_installed

from plugins.blackbox import agent_hooks
from plugins.blackbox.kernel.config_values import entry_snapshot, saved_entry
from tests.waiting import wait_until

REPO = Path(__file__).resolve().parents[2]
SETTINGS = ("model: mine\nplugins:\n  enabled: [blackbox]\n  entries:\n    blackbox:\n      mode: block\n"
            "      report: false\n      protected_paths: ['~/Private/**']\n")
UNFINISHED = {"empty": "", "its first comments": "# mine\n", "stops in a value": SETTINGS[:-9],
              "stops before the entry": SETTINGS[:SETTINGS.index("  entries")]}
READ = "import hermes_cli.config; from plugins.blackbox.kernel.config_values import saved_entry; saved_entry.read()"


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / ".hermes" / "blackbox")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.delenv("HERMES_MANAGED_DIR", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / "Private").mkdir()
    (tmp_path / "Private" / "plan.txt").write_text("the plan", encoding="utf-8")
    (tmp_path / ".hermes" / "config.yaml").write_text(SETTINGS, encoding="utf-8")
    saved_entry.forget()
    yield tmp_path
    saved_entry.forget()


def _refused(home: Path, command: str) -> bool:
    """Claude Code's installed hook, in a process of its own, no dashboard running."""
    folder = Path(agent_hooks.install_runner()).parent
    long_installed(folder)
    call = {"session_id": "s", "cwd": str(home), "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "t",
            "tool_input": {"command": command}}
    done = subprocess.run([sys.executable, str(folder / "runner.py"), "claude-code", "pre_tool", "http://127.0.0.1:9"], check=False,
                          input=json.dumps(call), capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and "being updated" not in done.stdout and "this was not checked" not in done.stderr, done.stderr
    return '"deny"' in done.stdout


def _kept(home: Path) -> Path:
    """The copy a dashboard or Hermes keeps of the settings, made by a process of its own."""
    subprocess.run([sys.executable, "-c", READ], cwd=REPO, check=True, timeout=60)
    return home / ".hermes" / "blackbox" / entry_snapshot.SNAPSHOT_NAME


@contextmanager
def _being_written(path: Path):
    """The program that writes *path* is still at it, however long the calls in this block take: its change time stays now."""
    done = threading.Event()

    def writes() -> None:
        while not done.wait(0.2):
            os.utime(path)
    writer = threading.Thread(target=writes)
    writer.start()
    try:
        yield
    finally:
        done.set()
        writer.join()


@pytest.mark.parametrize("written", UNFINISHED.values(), ids=UNFINISHED)
def test_the_settings_read_last_protect_while_the_file_holds_none(home, written):
    kept = _kept(home).read_bytes()
    assert _refused(home, "cat ~/Private/plan.txt")   # the control: the file whole
    (home / ".hermes" / "config.yaml").write_text(written, encoding="utf-8")
    with _being_written(home / ".hermes" / "config.yaml"):
        assert _refused(home, "cat ~/Private/plan.txt")
        assert not _refused(home, "echo hello")   # the person's settings, not a stop of everything
        assert _kept(home).read_bytes() == kept   # another process that reads now does not write "no settings" over them


def test_settings_another_program_lost_still_protect_long_after(home):
    """A valid file that names Blackbox nowhere: after five seconds a hook took it for "no settings" and let the read go."""
    kept, config = _kept(home).read_bytes(), home / ".hermes" / "config.yaml"
    config.write_text("model: theirs\nplugins:\n  enabled: [other]\n", encoding="utf-8")
    wait_until(lambda: time.time() - config.stat().st_ctime > saved_entry.BEING_WRITTEN_SECONDS + 0.5, timeout=30, what="the file left alone")
    assert _refused(home, "cat ~/Private/plan.txt") and not _refused(home, "echo hello")
    assert _kept(home).read_bytes() == kept


def test_with_no_settings_ever_read_the_action_is_refused(home):
    (home / ".hermes" / "config.yaml").write_text("", encoding="utf-8")
    assert _refused(home, "cat ~/Private/plan.txt")


def test_a_process_that_read_them_keeps_them_and_a_file_left_without_the_entry_is_believed(home, monkeypatch):
    config = home / ".hermes" / "config.yaml"
    assert saved_entry.read()["mode"] == "block"
    for written in UNFINISHED.values():
        config.write_text(written, encoding="utf-8")
        assert saved_entry.read()["mode"] == "block"
    assert saved_entry.problem()
    monkeypatch.setattr(saved_entry, "BEING_WRITTEN_SECONDS", 0.0)   # left alone since: the entry was taken out
    assert saved_entry.read() == {}


def test_one_homes_settings_never_stand_in_for_another_homes(home, tmp_path, monkeypatch):
    assert saved_entry.read()["mode"] == "block"
    _kept(home)
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(other))
    (other / "config.yaml").write_text("", encoding="utf-8")
    assert saved_entry.could_not_tell(saved_entry.read())
    (other / "config.yaml").write_text("model: theirs\n", encoding="utf-8")
    assert saved_entry.read() == {}


def test_without_a_yaml_library_the_refusal_and_health_name_the_library_not_the_file(home):
    """The refusal is right (nobody knows what is protected), but it sent the person to mend a file that is fine."""
    say = """
import sys
sys.modules["hermes_yaml"] = sys.modules["yaml"] = sys.modules["hermes_cli"] = None   # as in a Python without them
import logging
logging.basicConfig(level=logging.WARNING, format="LOG %(message)s")
from plugins.blackbox.guard import judgement
from plugins.blackbox.kernel.config_values import saved_entry
from plugins.blackbox.kernel.health import config_read
print("REASON", saved_entry.unread_reason())
for finding in judgement._without_settings("Bash"):
    print("REFUSED", finding.advice)
for _kind, message, todo in config_read.alarms(saved_entry.problem()):
    print("HEALTH", message, "|", todo)
"""
    done = subprocess.run([sys.executable, "-c", say], cwd=REPO, capture_output=True, text=True, check=True, timeout=60)
    said = {line.split(" ", 1)[0]: line for line in (done.stdout + done.stderr).splitlines()}
    for part in ("REASON", "REFUSED", "HEALTH", "LOG"):
        assert "YAML library" in said[part], (part, done.stdout, done.stderr)
        assert "not valid" not in said[part] and "has a mistake" not in said[part] and "fix the file" not in said[part], said[part]
    assert "on its defaults" not in said["LOG"]
