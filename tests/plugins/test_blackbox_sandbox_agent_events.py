"""Every agent's events are closed to READS too, in every layer (security sweep of the 1.10 line, finding E1; the same
class as finding 10, ``test_blackbox_sandbox_agent_timelines.py``).

``$BLACKBOX_HOME/events/log.jsonl`` (``kernel.event_log``) holds every agent's events, each with the instance it is
about and the summary the owner-only approval reasons are written in. The API hands an agent only its own instance's
events, but the sandbox closed the folder to writes only, so a sandboxed agent read every agent's events straight
from disk, past that filter. The events folder is now one of the kernel's closed agent-record places
(``kernel.protected_defaults.CLOSED_RECORDS``, the one definition both OSes and the hooks read, LES-137), listed
whether or not it exists yet, and every sandbox profile denies it. The rest of Blackbox's home stays readable.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.detection.paths import guard_secrets
from plugins.blackbox.kernel import event_log, protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


def _blackbox_home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    (real / "bb" / "own-note.txt").write_text("AUDIT\n", encoding="utf-8")
    return real


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))


def _run_sandboxed(home, *paths):
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    return subprocess.run([str(sandbox.launcher_dir() / "codex"), *map(str, paths)],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home),
                               "BLACKBOX_HOME": str(home / "bb")})


def test_the_event_log_keeps_its_events_in_the_kernels_closed_records_place(tmp_path, monkeypatch):
    home = _blackbox_home(tmp_path, monkeypatch)
    assert event_log.folder() == home.joinpath("bb", *protected_defaults.AGENT_EVENTS)
    assert protected_defaults.AGENT_EVENTS in protected_defaults.CLOSED_RECORDS
    assert protected_defaults.AGENT_TIMELINES in protected_defaults.CLOSED_RECORDS


def test_every_layer_closes_every_closed_records_place_before_it_exists(tmp_path, monkeypatch):
    """The drift guard (LES-137): each place in the kernel's one definition is closed by the hooks and by every sandbox
    profile (macOS's Seatbelt and Linux's render the same policy), and listed while the folder does not exist yet (a
    first session can start before the first event is written)."""
    home = _blackbox_home(tmp_path, monkeypatch)
    for parts in protected_defaults.CLOSED_RECORDS:
        place = str(home.joinpath("bb", *parts))
        assert not os.path.exists(place)
        assert place in guard_secrets.builtin_patterns(), parts
        assert place in _policy().denied_folders, parts


def test_the_hooks_refuse_a_read_of_the_event_log_in_every_mode(tmp_path, monkeypatch):
    home = _blackbox_home(tmp_path, monkeypatch)
    event_log.emit("approval.waiting", "change-1", "the owner's reason", agent="codex", instance="another agent")
    log = home / "bb" / "events" / "log.jsonl"
    assert log.is_file()
    for tool, call in (("terminal", {"command": f"cat {log}"}), ("terminal", {"command": f"grep -h reason {log.parent}/*"}),
                       ("read_file", {"path": str(log)})):
        assert guard_secrets.reads_a_secret(tool, call) == guard_secrets.EVIDENCE, call
    assert guard_secrets.reads_a_secret("terminal", {"command": f"cat {home / 'bb' / 'own-note.txt'}"}) == ""


@REAL
def test_a_session_started_before_the_first_event_can_not_read_the_event_log_but_reads_the_rest(tmp_path, monkeypatch):
    home = _blackbox_home(tmp_path, monkeypatch)
    changes.reset()
    try:
        sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))   # no events folder yet
        event_log.emit("approval.waiting", "change-1", "the owner's reason", agent="codex", instance="another agent")
        done = _run_sandboxed(home, home / "bb" / "events" / "log.jsonl", home / "bb" / "events" / "head.json",
                              home / "bb" / "own-note.txt")
    finally:
        changes.reset()
    assert done.stdout.split() == ["REFUSED", "REFUSED", "AUDIT"], done.stderr
