"""``hermes blackbox status`` counts the findings from the engine, and says when it can not tell — never a 0 it
did not read (DEC-385).

The findings log is closed to every agent (DEC-385). ``status`` counted ``audit.count_findings()`` from the file,
and a refused read comes back as no rows, so a status run inside an agent's sandbox (Blackbox's own assistant runs
it) printed "findings logged: 0". Now the count is the engine's own (the owner's ``findings.recent`` total, the
dashboard's figure) whenever the engine answers the owner; without it, the file is counted when it can be read,
and otherwise status says it could not tell.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from types import SimpleNamespace

import pytest
from _blackbox_fakes import dkg_client_fake
from _blackbox_loader import load_blackbox

cli = load_blackbox("cli")
config = load_blackbox("kernel.config")
bundled_sdk = load_blackbox("kernel.bundled_sdk")


def _refuse():
    raise OSError("no network in a test")


@pytest.fixture
def status(tmp_path, monkeypatch, capsys):
    """Run ``status`` with the engine part given (*engine*: what ``_print_engine`` returns) and print its findings line."""
    home = tmp_path / "blackbox"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    monkeypatch.setattr(cli, "load_blackbox_config", lambda: config.BlackboxConfig(detection_backend="legacy-cache"))
    monkeypatch.setattr(cli, "DkgClient", dkg_client_fake(lambda **kwargs: SimpleNamespace(reachable=lambda: False)))
    counts = dict.fromkeys(["injection", "escalation", "dependency", "fileaccess", "skill", "ioc"], 1)
    monkeypatch.setattr(cli.ruleset, "get", lambda cfg: SimpleNamespace(counts=lambda: counts, verified_scope=None))
    monkeypatch.setattr(cli.ruleset, "verified_progress", lambda graph: None)
    for quiet in ("_print_health", "_print_coding_agents"):
        monkeypatch.setattr(cli, quiet, lambda *args: None)
    monkeypatch.setattr(cli.attach, "print_attached_targets", lambda: None)
    monkeypatch.setattr(cli, "print_community_status", lambda cfg: None)
    monkeypatch.setattr(cli.system_helper, "status_text", lambda: "")
    monkeypatch.setattr(socket.socket, "connect", lambda self, address: _refuse())   # never a real port (LES-120)

    def run(engine) -> str:
        monkeypatch.setattr(cli, "_print_engine", lambda: engine)
        assert cli._cmd_status(argparse.Namespace()) == 0
        (line,) = [text for text in capsys.readouterr().out.splitlines() if "findings logged" in text]
        return line
    run.home = home
    return run


def _starting(*args, **kwargs):
    raise bundled_sdk.client().errors.BlackboxError("the engine is starting", code="engine_starting")


def _owner_engine(total=None, refuses=False):
    """The owner client ``_print_engine`` hands on: its settings not read yet, its findings count *total*."""
    def recent(limit=20, cursor=None):
        if refuses:
            _starting()
        return SimpleNamespace(items=(), total=total, next_cursor="")
    return SimpleNamespace(findings=SimpleNamespace(list=recent), settings=SimpleNamespace(get=_starting))


def _write_findings(home, count: int) -> None:
    rows = [{"ts": n, "finding": {"identifier": f"ioc:x{n}", "title": "t", "severity": "high"}} for n in range(count)]
    (home / "findings.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_the_count_is_the_engines_when_it_answers_the_owner(status):
    _write_findings(status.home, 1)
    assert status(_owner_engine(total=42)).split()[-1] == "42"


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="a file its owner can not read needs a POSIX non-root user")
def test_a_findings_log_that_can_not_be_read_is_could_not_tell_never_zero(status):
    _write_findings(status.home, 3)
    os.chmod(status.home / "findings.jsonl", 0)   # what the sandbox does to an agent's read of it (DEC-385)
    try:
        line = status(None)
    finally:
        os.chmod(status.home / "findings.jsonl", 0o600)
    assert "could not tell" in line and not line.rstrip().endswith(" 0")


def test_without_the_engine_a_readable_log_is_counted(status):
    _write_findings(status.home, 2)
    assert status(None).split()[-1] == "2"


def test_an_engine_that_refuses_the_count_falls_back_to_the_log(status):
    _write_findings(status.home, 2)
    assert status(_owner_engine(refuses=True)).split()[-1] == "2"
