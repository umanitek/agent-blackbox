"""A write to Blackbox's control API is seen however the HTTP client's flags are run together
(FIX-0646, pentest 2026-12-03): ``curl -XPOST …:9700/api/mode``, ``-sXPUT``, ``-Fa=b`` and ``-Tf``
passed the self-protection check, which needed a word boundary after the flag letter."""

from __future__ import annotations

import pytest

from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes").mkdir()
    (tmp_path / "proj").mkdir()
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


def _decision(home, command: str) -> str:
    return hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home / "proj"), agent="claude-code")["decision"]


def test_run_together_writing_flags_to_the_control_api_are_refused(home):
    for command in ("curl -XPOST http://127.0.0.1:9700/api/mode", "curl -sXPUT http://localhost:9700/api/settings",
                    "curl -Fa=b http://127.0.0.1:9700/api/x", "curl -Tf http://127.0.0.1:9700/api/x"):
        assert _decision(home, command) == "block", command


def test_quoted_and_abbreviated_writing_flags_are_refused(home):
    """Re-review 2026-12-03 (R4): ``curl "-XPOST"`` (the quote hid the flag) and ``--dat`` (a prefix
    curl still reads as --data) switched Blackbox's mode unseen."""
    for command in ('curl "-XPOST" http://127.0.0.1:9700/api/mode', "curl '-sXPUT' http://localhost:9700/api/settings",
                    "curl --dat mode=audit http://127.0.0.1:9700/api/mode", "curl --dat=mode=audit http://127.0.0.1:9700/api/mode",
                    "curl --req POST http://127.0.0.1:9700/api/mode"):
        assert _decision(home, command) == "block", command


def test_reads_and_other_hosts_pass(home):
    for command in ("curl -s http://127.0.0.1:9700/api/health", "curl -fsSL http://127.0.0.1:9700/api/status",
                    "curl -XPOST https://example.com/api"):
        assert _decision(home, command) != "block", command


def test_a_write_to_the_nodes_rule_store_is_refused_and_a_read_passes(home, monkeypatch):
    """Pentest 2026-12-03 (E7): the store takes SPARQL updates with no authentication, and a write to
    its port (the node-managed default, or the one the installer wrote into the node's config) was
    not seen — only the dashboard's and the node's ports were guarded."""
    node_home = home / "dkg"
    node_home.mkdir()
    (node_home / "config.json").write_text('{"store": {"backend": "oxigraph-server", "options": {"port": 7879}}}', encoding="utf-8")
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(node_home))
    for command in ("curl -XPOST http://127.0.0.1:7879/update --data 'DROP ALL'",
                    "python3 -c \"import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:7879/update', data=b'x'))\""):
        assert _decision(home, command) == "block", command
    assert _decision(home, "curl -s http://127.0.0.1:7879/query?query=ASK%7B%7D") != "block"
    for other in ("curl -XPOST http://127.0.0.1:8080/update", "curl -XPOST http://127.0.0.1:7878/update"):   # another program's store
        assert _decision(home, other) != "block", other
    (node_home / "config.json").write_text('{"store": {"backend": "oxigraph-server"}}', encoding="utf-8")   # no port named: the default
    from plugins.blackbox.detection.paths import guard_settings
    guard_settings._PORTS._until = 0.0
    assert _decision(home, "curl -s http://localhost:7878/update -d update=x") == "block"
