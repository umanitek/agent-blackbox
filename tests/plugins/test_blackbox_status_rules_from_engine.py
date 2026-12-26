"""``hermes blackbox status`` tells the rules from the engine when this program may not read the rule map, and never
calls an unread map empty (decided after the 1.10 review).

The rule map (``ruleset.json``) is closed to agents, and Blackbox's assistant runs ``status`` inside its sandbox. Read
there, the map came back as no rules, and status printed "UNPROTECTED: threat ruleset is EMPTY" for a machine whose
engine held every rule. Now, when the map can not be read, status asks the engine for its rule counts
(``threats.status``: the owner's client, or an agent's) and otherwise says it could not tell.
"""

from __future__ import annotations

import argparse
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

pytestmark = pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="an unreadable file needs a POSIX non-root user")
KINDS = ["injection", "escalation", "dependency", "fileaccess", "skill", "ioc"]


def _refuse():
    raise OSError("no network in a test")


def _starting(*args, **kwargs):
    raise bundled_sdk.client().errors.BlackboxError("the engine is starting", code="engine_starting")


@pytest.fixture
def status(tmp_path, monkeypatch, capsys):
    home = tmp_path / "blackbox"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    (home / "ruleset.json").write_text("{}", encoding="utf-8")
    os.chmod(home / "ruleset.json", 0)   # what the sandbox does to an agent's read of it
    monkeypatch.setattr(cli, "load_blackbox_config", lambda: config.BlackboxConfig(detection_backend="legacy-cache"))
    monkeypatch.setattr(cli, "DkgClient", dkg_client_fake(lambda **kwargs: SimpleNamespace(reachable=lambda: False)))
    # As an unread map reads: no rules at all.
    monkeypatch.setattr(cli.ruleset, "get", lambda cfg: SimpleNamespace(counts=lambda: dict.fromkeys(KINDS, 0), verified_scope=None))
    monkeypatch.setattr(cli.ruleset, "verified_progress", lambda graph: None)
    for quiet in ("_print_health", "_print_coding_agents"):
        monkeypatch.setattr(cli, quiet, lambda *args: None)
    monkeypatch.setattr(cli.attach, "print_attached_targets", lambda: None)
    monkeypatch.setattr(cli, "print_community_status", lambda cfg: None)
    monkeypatch.setattr(cli.system_helper, "status_text", lambda: "")
    monkeypatch.setattr(socket.socket, "connect", lambda self, address: _refuse())   # never a real port (LES-120)

    def run(engine, agent_client=None) -> str:
        monkeypatch.setattr(cli, "_print_engine", lambda: engine)
        fake_sdk = SimpleNamespace(connect=lambda **kwargs: agent_client or SimpleNamespace(running=False),
                                   errors=bundled_sdk.client().errors, Client=type("Client", (), {}))
        monkeypatch.setattr(bundled_sdk, "client", lambda: fake_sdk)
        try:
            assert cli._cmd_status(argparse.Namespace()) == 0
        finally:
            os.chmod(home / "ruleset.json", 0o600)
        return capsys.readouterr().out
    return run


def _with_rules(verified=1234, community=56):
    rules = SimpleNamespace(state="synced", verified_rules=verified, community_rules=community)
    return SimpleNamespace(threats=SimpleNamespace(status=lambda: rules), settings=SimpleNamespace(get=_starting),
                           findings=SimpleNamespace(list=lambda limit=20, cursor=None: SimpleNamespace(total=7)), running=True)


def test_an_unreadable_rule_map_is_told_from_the_engine(status):
    out = status(_with_rules())
    (line,) = [text for text in out.splitlines() if text.strip().startswith("ruleset:")]
    assert "1,234 verified" in line and "56 community" in line
    assert "EMPTY" not in out and "UNPROTECTED" not in out and "SETUP NEEDED" not in out


def test_an_agents_client_tells_the_rules_too(status):
    out = status(None, agent_client=_with_rules(9, 0))
    (line,) = [text for text in out.splitlines() if text.strip().startswith("ruleset:")]
    assert "9 verified" in line and "EMPTY" not in out


def test_with_no_engine_an_unreadable_rule_map_is_could_not_tell(status):
    out = status(None)
    (line,) = [text for text in out.splitlines() if text.strip().startswith("ruleset:")]
    assert "could not tell" in line and "EMPTY" not in out and "UNPROTECTED" not in out
