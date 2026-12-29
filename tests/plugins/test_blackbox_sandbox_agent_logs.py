"""Every agent's findings and activity logs are closed to READS too, in every layer (security sweep of the 1.10 line, in
the class of findings 10 and E1: ``test_blackbox_sandbox_agent_timelines.py``, ``test_blackbox_sandbox_agent_events.py``).

``$BLACKBOX_HOME/findings.jsonl`` holds every finding with its evidence, ``audit.jsonl`` every recorded tool call and
session, ``file_access.jsonl`` the files agents touched and ``dependencies.jsonl`` every package they installed
(``audit.log_store``); each other agent's pair sits beside them (``findings.<agent>.jsonl``,
``audit.<agent>.jsonl``), and records waiting for the logs' lock in ``.pending-records/``. The sandbox closed them to
writes only, so a sandboxed agent read what every agent did straight from disk. They are now kernel closed records
(``kernel.protected_defaults.CLOSED_RECORDS`` and, for each agent's own pair, ``CLOSED_RECORD_PATTERNS``: the one
definition the hooks and every OS's sandbox profile read, LES-137), listed whether or not they exist yet, and the writers
take their paths from it. The dashboard and the engine read them outside the sandbox; the rest of Blackbox's home stays
readable.
"""

from __future__ import annotations

import fnmatch
import os
import subprocess
import sys

import pytest

from plugins.blackbox.audit import findings as audit_findings, log_store
from plugins.blackbox.detection.paths import guard_secrets
from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
FINDING = {"identifier": "pkg:npm/left-padd", "title": "a listed package", "severity": "high", "evidence": "npm i left-padd"}


def _blackbox_home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    (real / "bb" / "own-note.txt").write_text("OWN\n", encoding="utf-8")
    return real


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))


def _write_every_log():
    """What Blackbox writes outside the sandbox: Hermes' pair, another agent's pair and a record kept for the lock."""
    audit_findings.record(event="pre_tool_call", findings=[FINDING], detail={"tool_name": "terminal"})
    audit_findings.record_for("codex", event="pre_tool_call", findings=[FINDING], detail={"tool_name": "shell"})
    audit_findings.record_file_access("read_file", "/Users/someone/secret-project/plan.md", "read")
    audit_findings.record_dependency("npm", "left-padd", "1.0.0", "terminal")
    log_store._write_pending(log_store._home() / "audit.jsonl", '{"event": "kept"}')


def _logs(home):
    bb = home / "bb"
    return [bb / "findings.jsonl", bb / "audit.jsonl", bb / "findings.codex.jsonl", bb / "audit.codex.jsonl",
            bb / "file_access.jsonl", bb / "dependencies.jsonl", *sorted((bb / ".pending-records").iterdir())]


def test_the_writers_take_their_log_paths_from_the_kernels_closed_records(tmp_path, monkeypatch):
    home = _blackbox_home(tmp_path, monkeypatch)
    for place in (protected_defaults.AGENT_FINDINGS, protected_defaults.AGENT_AUDIT, protected_defaults.AGENT_FILE_ACCESS,
                  protected_defaults.AGENT_DEPENDENCIES, protected_defaults.PENDING_RECORDS):
        assert place in protected_defaults.CLOSED_RECORDS
    _write_every_log()
    bb = home / "bb"
    assert log_store.log_file(protected_defaults.AGENT_FINDINGS) == bb.joinpath(*protected_defaults.AGENT_FINDINGS)
    assert log_store.log_file(protected_defaults.AGENT_AUDIT, "codex") == bb / "audit.codex.jsonl"
    assert log_store.log_file(protected_defaults.AGENT_FILE_ACCESS) == bb / "file_access.jsonl"
    assert log_store.log_file(protected_defaults.AGENT_DEPENDENCIES) == bb / "dependencies.jsonl"
    for path in _logs(home):
        assert path.is_file(), path
    each = [path.name for path in _logs(home) if path.parent == bb]
    for name in ("findings.codex.jsonl", "audit.codex.jsonl"):
        assert any(fnmatch.fnmatch(name, parts[-1]) for parts in protected_defaults.CLOSED_RECORD_PATTERNS), name
    assert [row["identifier"] for row in audit_findings.read_findings()] == [FINDING["identifier"]] * 2, each


def test_every_layer_closes_every_log_place_before_it_exists(tmp_path, monkeypatch):
    """The drift guard (LES-137): each log place and pattern in the kernel's one definition is closed by the hooks and
    by every sandbox profile, and listed while nothing exists yet (a first session can start before the first row)."""
    home = _blackbox_home(tmp_path, monkeypatch)
    assert not any(home.joinpath("bb", *parts).exists() for parts in protected_defaults.CLOSED_RECORDS)
    policy = _policy()
    for parts in protected_defaults.CLOSED_RECORDS:
        place = str(home.joinpath("bb", *parts))
        assert place in guard_secrets.builtin_patterns(), parts
        assert place in policy.denied_folders, parts
    for parts in protected_defaults.CLOSED_RECORD_PATTERNS:
        pattern = str(home.joinpath("bb", *parts))
        assert pattern in guard_secrets.builtin_patterns(), parts
        assert pattern in policy.denied_globs, parts


def test_the_hooks_refuse_a_read_of_any_agents_log_in_every_mode_and_leave_the_rest(tmp_path, monkeypatch):
    home = _blackbox_home(tmp_path, monkeypatch)
    _write_every_log()
    for path in _logs(home):
        for tool, call in (("terminal", {"command": f"cat {path}"}), ("read_file", {"path": str(path)})):
            assert guard_secrets.reads_a_secret(tool, call) == guard_secrets.EVIDENCE, call
    assert guard_secrets.reads_a_secret("terminal", {"command": f"grep -h left-padd {home / 'bb'}/*.jsonl"}) == guard_secrets.EVIDENCE
    assert guard_secrets.reads_a_secret("terminal", {"command": f"cat {home / 'bb' / 'own-note.txt'}"}) == ""


@REAL
def test_a_session_started_before_the_first_row_can_not_read_any_log_but_reads_the_rest(tmp_path, monkeypatch):
    home = _blackbox_home(tmp_path, monkeypatch)
    changes.reset()
    try:
        sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))   # no log exists yet
        _write_every_log()
        fake = home / "real-bin"
        fake.mkdir()
        (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
        (fake / "codex").chmod(0o755)
        logs = _logs(home)
        done = subprocess.run([str(sandbox.launcher_dir() / "codex"), *map(str, logs), str(home / "bb" / "own-note.txt")],
                              capture_output=True, text=True, timeout=30, check=False,
                              env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home),
                                   "BLACKBOX_HOME": str(home / "bb")})
    finally:
        changes.reset()
    assert done.stdout.split() == ["REFUSED"] * len(logs) + ["OWN"], done.stderr
