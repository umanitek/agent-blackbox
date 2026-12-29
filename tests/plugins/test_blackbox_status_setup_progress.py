"""Status preserves setup guidance and backend-specific verified progress."""

import argparse
import socket
import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from _blackbox_fakes import dkg_client_fake
from _blackbox_loader import load_blackbox

cli = load_blackbox("cli")
config = load_blackbox("kernel.config")


@pytest.mark.parametrize("backend", ["legacy-cache", "dkg"])
@pytest.mark.parametrize("installed", [False, True])
def test_empty_graph_status_distinguishes_setup_and_compilation(
    tmp_path, monkeypatch, capsys, backend, installed,
):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    command = tmp_path / "dkg"
    if installed:
        command.write_text("#!/bin/sh\n", encoding="utf-8")
    cfg = config.BlackboxConfig(dkg_bin=str(command), detection_backend=backend)
    counts = dict.fromkeys(["injection", "escalation", "dependency", "fileaccess", "skill", "ioc"], 0)
    monkeypatch.setattr(cli, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(cli, "DkgClient", dkg_client_fake(lambda **kwargs: SimpleNamespace(reachable=lambda: False)))
    monkeypatch.setattr(cli.ruleset, "get", lambda cfg: SimpleNamespace(counts=lambda: counts))
    monkeypatch.setattr(cli.ruleset, "verified_progress", lambda graph: {
        "assets_total": 10, "assets_compiled": 3,
    })
    monkeypatch.setattr(cli, "_print_health", lambda *args: None)
    monkeypatch.setattr(cli.attach, "print_attached_targets", lambda: None)
    monkeypatch.setattr(cli, "_print_engine", lambda: None)   # never a real port in a test (LES-120)
    monkeypatch.setattr(cli, "print_community_status", lambda cfg: None)
    monkeypatch.setattr(cli.audit, "count_findings", lambda: 0)

    assert cli._cmd_status(argparse.Namespace()) == 0

    out = capsys.readouterr().out
    assert ("SETUP NEEDED" in out) is (not installed)
    assert ("hermes blackbox setup" in out) is (not installed)
    assert ("UNPROTECTED" in out) is installed
    assert ("blackbox sync --wait" in out) is installed
    assert ("3 of 10 assets compiled into rules" in out) is (backend == "legacy-cache")
    assert ("live local graph queries" in out) is (backend == "dkg")


def _refuse():
    raise ConnectionRefusedError("a test opens no port")


@pytest.mark.parametrize("lookups_live", [True, False])
def test_status_names_an_older_full_reads_date_only_while_lookups_answer_live(monkeypatch, capsys, lookups_live):
    """Owner's report (2026-12-22): the compile record said 281 of 281 from days ago while the live lookups
    answered over 2,815 verified assets. Live: the count is named against what the lookups cover, with the
    last full read's date. Not live: the record is shown as before."""
    read_at = time.time() - 2 * 86_400
    scope = SimpleNamespace(ready=True, store_url="http://127.0.0.1:1/store", fallback="off",
                            assertion_graphs=frozenset(f"urn:graph:{n}" for n in range(2_815)))
    monkeypatch.setattr(cli.ruleset, "verified_progress", lambda graph: {
        "assets_total": 281, "assets_compiled": 281, "at": read_at})
    monkeypatch.setattr(cli.ruleset.live.first_load, "still_loading", lambda graph: False)
    monkeypatch.setattr(cli.ruleset.live.HEALTH, "read", lambda: SimpleNamespace(degraded=not lookups_live,
                                                                                    store_answers=False, problem=lambda: "down"))
    monkeypatch.setattr(cli.ruleset.live, "graph_reachable", lambda _scope: lookups_live)   # status asks the store itself
    counts = dict.fromkeys(["injection", "escalation", "dependency", "fileaccess", "skill", "ioc"], 1)
    rs = SimpleNamespace(verified_scope=scope, context_graph_id="g", counts=lambda: counts)
    monkeypatch.setattr(cli, "load_blackbox_config", lambda: config.BlackboxConfig(detection_backend="legacy-cache"))
    monkeypatch.setattr(cli, "DkgClient", dkg_client_fake(lambda **kwargs: SimpleNamespace(reachable=lambda: True)))
    monkeypatch.setattr(cli.ruleset, "get", lambda cfg: rs)
    for quiet in ("_print_engine", "_print_health", "_print_this_machine", "_print_coding_agents"):
        monkeypatch.setattr(cli, quiet, lambda *args: None)
    monkeypatch.setattr(cli.attach, "print_attached_targets", lambda: None)
    monkeypatch.setattr(cli, "print_community_status", lambda cfg: None)
    connects = []   # never a real port in a test (LES-120): every connect is recorded and refused
    monkeypatch.setattr(socket.socket, "connect", lambda self, address: connects.append(address) or _refuse())
    monkeypatch.setattr(socket.socket, "connect_ex", lambda self, address: connects.append(address) or 1)

    assert cli._cmd_status(argparse.Namespace()) == 0
    assert connects == []

    (line,) = [text for text in capsys.readouterr().out.splitlines() if "verified graph:" in text]
    day = datetime.fromtimestamp(read_at, UTC)
    if lookups_live:
        assert f"281 of 2,815 assets, last full read {day:%b} {day.day}" in line and "%" not in line
    else:
        assert "281 of 281 assets compiled into rules" in line and "last full read" not in line
