"""Blackbox protects inside a Hermes that no longer has the names it borrows.

2026-12-27: current Hermes dropped one function from its ``utils``. ``detection/reviewer.py`` imported it at the top, for the
optional AI reviewer, so the whole guard failed to load: every tool call passed unchecked
and ``hermes blackbox`` had no commands. A broken import is silent behind the fail-open hooks (FIX-0017), so each
case here runs the plugin in a fresh process whose Hermes modules are gone, or are there and hold none of those names.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

#: Loads the plugin as Hermes does (``hermes_plugins.blackbox``); argv: the repository, "gone" or "renamed", the question.
PROBE = '''
import importlib, json, os, pkgutil, sys, types
from pathlib import Path
repo, hermes, question = sys.argv[1:4]
YAML = "hermes_yaml"   # the settings can not be read without a YAML library; kernel/yaml_files has its own fallback
ours = {path.stem for path in Path(repo).iterdir() if path.suffix == ".py" or (path / "__init__.py").is_file()} - {YAML, "tests"}

class Hermes:
    """Stands in for every top-level module of Hermes: not there, or empty."""
    def find_spec(self, name, path=None, target=None):
        place = Path(repo, *name.split("."))
        if name.split(".")[0] not in ours or not (place.is_dir() or place.with_suffix(".py").is_file()):
            return None   # not Hermes's, or a name inside one of its modules: that name is what is missing
        if hermes == "gone":
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return importlib.machinery.ModuleSpec(name, self, is_package=True)
    def create_module(self, spec): return None
    def exec_module(self, module): pass

sys.meta_path.insert(0, Hermes())
sys.path.append(repo)
namespace = types.ModuleType("hermes_plugins"); namespace.__path__ = [repo + "/plugins"]
sys.modules["hermes_plugins"] = namespace
blackbox = importlib.import_module("hermes_plugins.blackbox")

def modules():
    failed = {}
    for found in pkgutil.walk_packages(blackbox.__path__, "hermes_plugins.blackbox.", onerror=lambda name: None):
        if ".devtools" in found.name or found.name.endswith("__main__"):
            continue
        try:
            importlib.import_module(found.name)
        except ImportError as error:
            failed[found.name] = str(error)
    return failed

def guard():
    hooks, commands = {}, {}
    class Context:
        def register_hook(self, name, hook): hooks[name] = hook
        def register_cli_command(self, name, help, setup, **_): commands[name] = setup
    blackbox.register(Context())
    def ask(tool, args): return hooks["pre_tool_call"](tool_name=tool, args=args, task_id="t", session_id="s", tool_call_id="c")
    import argparse
    parser = argparse.ArgumentParser(); commands["blackbox"](parser)
    key = os.path.join(os.environ["HOME"], ".ssh", "id_rsa")
    return {"key": ask("read_file", {"path": key}), "shell": ask("terminal", {"command": "cat ~/.ssh/id_rsa"}),
            "plain": ask("terminal", {"command": "echo hello"}), "help": parser.format_help()}

print("ANSWER " + json.dumps(globals()[question](), default=str))
'''


@pytest.fixture
def ask(tmp_path):
    """Asks the probe one question, for a person who chose Block and has a key in ``~/.ssh``."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_rsa").write_text("not a key\n", encoding="utf-8")
    hermes = home / ".hermes"
    hermes.mkdir()
    (hermes / "config.yaml").write_text(
        "plugins:\n  enabled: [blackbox]\n  entries:\n    blackbox:\n      mode: block\n", encoding="utf-8")

    def answer(how: str, question: str) -> dict:
        done = subprocess.run([sys.executable, "-c", PROBE, str(REPO), how, question], cwd=home, capture_output=True, text=True, timeout=120,
                              check=False, env={"HOME": str(home), "HERMES_HOME": str(hermes), "BLACKBOX_HOME": str(hermes / "blackbox"),
                                                "PATH": os.environ["PATH"], "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"})
        said = [line for line in done.stdout.splitlines() if line.startswith("ANSWER ")]
        assert said, done.stderr
        return json.loads(said[-1].removeprefix("ANSWER "))
    return answer


HERMES = pytest.mark.parametrize("hermes", ["gone", "renamed"])


@HERMES
def test_no_module_of_the_plugin_needs_a_hermes_name_to_load(ask, hermes):
    assert ask(hermes, "modules") == {}


def test_a_secret_reader_that_fails_leaves_the_settings_readable(monkeypatch):
    """Every settings read asks Hermes for the optional reviewer's key."""
    from agent import secret_scope
    from _blackbox_loader import load_blackbox

    def changed(name, default):
        raise AssertionError("not reached: called with one argument")
    monkeypatch.setattr(secret_scope, "get_secret_str", changed)
    assert load_blackbox("kernel.host_secrets").read_host_secret("BLACKBOX_LLM_API_KEY") == ""
    assert load_blackbox("kernel.config").load_blackbox_config().mode


@HERMES
def test_the_guard_still_refuses_a_key_read_and_the_command_is_there(ask, hermes):
    answer = ask(hermes, "guard")
    for refused in ("key", "shell"):
        assert (answer[refused] or {}).get("action") == "block", answer
    assert answer["plain"] is None, answer
    assert "setup" in answer["help"] and "status" in answer["help"]


def test_a_chat_that_hermes_can_not_hold_says_so(monkeypatch, capsys):
    from _blackbox_loader import load_blackbox
    command = load_blackbox("chat.command")
    monkeypatch.setitem(sys.modules, "hermes_cli.profiles", None)
    assert command.cmd_chat(None) == 1
    assert "protection is not affected" in capsys.readouterr().err
