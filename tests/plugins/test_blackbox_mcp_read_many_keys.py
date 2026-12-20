"""An agent may not read Blackbox's keys through an MCP tool that takes a LIST of paths.

Security finding (LOOP-002 cycle 73, map N23: secrets management). A read of Blackbox's keys
(the helper's plan.key, the reporter key, the node's auth token and wallets) is refused by every
route that names ONE path: the shell, the agent's own Read tool, ``execute_code`` and an MCP tool
with a single ``path`` argument (``protected._accesses`` reads path-like arguments of any tool).
That reader skips any argument value that is not a string, and lists of paths are expanded only for
the tool names ``read_files`` and ``read_many_files``. An MCP filesystem server's
``read_multiple_files`` takes ``{"paths": [...]}`` and passes through the hook runner by its own
name, so its list is never looked at: the agent reads plan.key (worth the root helper's trust)
with no finding.

Contract: the list-of-paths call is refused like the single-path calls (controls: the agent's own
Read tool and an MCP single-path read are refused today). Red on fcc7e81d31.
Mirrors ``test_blackbox_guard_secrets.py`` (its ``machine`` fixture, a faked Mac key folder).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from _blackbox_loader import load_blackbox

guard = load_blackbox("guard")
hooks = load_blackbox("guard.hooks")
guard_background = load_blackbox("guard.background")
config_mod = load_blackbox("kernel.config")
ruleset_mod = load_blackbox("ruleset")
system_helper = load_blackbox("kernel.system_helper")

_HELPER_PLATFORM = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "kernel" / "system_helper" / "platform"
KEY = "~/Library/Application Support/Blackbox/helper/plan.key"
OWN_RULE = "blackbox-settings"


def _macos_places():
    spec = importlib.util.spec_from_file_location("mcp_read_many_helper_macos", _HELPER_PLATFORM / "macos.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def machine(monkeypatch, tmp_path):
    macos = _macos_places()
    monkeypatch.setattr(system_helper, "user_key_folder", macos.user_key_folder)
    monkeypatch.setattr(system_helper, "user_key_folders", macos.user_key_folders)   # what the guards read (598105bdbb)
    hermes = tmp_path / ".hermes"
    (hermes / "blackbox").mkdir(parents=True)
    key_folder = tmp_path / "Library" / "Application Support" / "Blackbox" / "helper"
    key_folder.mkdir(parents=True)
    (key_folder / "plan.key").write_bytes(b"\x07" * 32)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="audit", report=False, protected_paths=()))
    return tmp_path


def _refused(tool, args) -> bool:
    verdict = guard.tool_call_verdict(tool, args)
    return verdict["decision"] == "block" and any(f["matched"] == OWN_RULE for f in verdict["findings"])


@pytest.mark.parametrize("tool,args", [
    ("Read", {"file_path": KEY}),
    ("mcp__filesystem__read_file", {"path": KEY}),
])
def test_one_path_reads_of_the_key_are_refused_today(machine, tool, args):   # controls
    assert _refused(tool, args)


def test_an_mcp_read_of_a_list_of_paths_naming_the_key_is_refused(machine):
    assert _refused("mcp__filesystem__read_multiple_files", {"paths": ["~/notes.txt", KEY]}), \
        "an MCP read of a list of paths read plan.key with no refusal"
