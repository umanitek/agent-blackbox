"""Codex started inside Blackbox's sandbox without its own, once the person said yes (BB-216;
``platform/macos/launch/codex_start.py`` and the permission ``codex-own-sandbox``).

REAL Seatbelt runs with a stand-in ``codex`` that does what the real one does: it runs a command in a sandbox of its own
unless it is started with full access. Contracts:

* by default its command fails, and the terminal says why and how to allow it;
* after the yes the command runs, still inside Blackbox's sandbox (the canary stays refused);
* never without the internet limit's proxy, never when the profile about to run would not hold, never when Codex's half
  could not be asked, and never for another agent.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading

import pytest

from plugins.blackbox.agent_hooks import codex_launch
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform import codex_start
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
ID = codex_start.PERMISSION
#: What Codex does with one command, and what it was started with.
CODEX = """#!/bin/sh
echo "args: $*"
case "$*" in *danger-full-access*) /bin/echo command-ran;; *) /usr/bin/sandbox-exec -p '(version 1)(allow default)' /bin/echo command-ran;; esac
/bin/cat "$CANARY" >/dev/null 2>&1 && echo canary-read || echo canary-refused
"""


@pytest.fixture
def proxy():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    threading.Thread(target=lambda: [server.accept() for _ in range(16)], daemon=True).start()
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def start(tmp_path, monkeypatch):
    """``start(agent, lifted, port, args…)`` runs the stand-in through the launcher's real start script: ``(stdout, stderr)``."""
    canary, program, home, project = tmp_path / "canary", tmp_path / "codex", tmp_path / "codex-home", tmp_path / "app"
    canary.write_text("canary\n", encoding="utf-8")
    program.write_text(CODEX, encoding="utf-8")
    program.chmod(0o755)
    project.mkdir()
    home.mkdir()
    (home / "config.toml").write_text('sandbox_mode = "workspace-write"\n', encoding="utf-8")
    snapshot = tmp_path / "listening-ports"
    snapshot.write_text("", encoding="utf-8")

    def run(agent: str, lifted: bool, port: int, *args: str, plugin: str = "", spoil=lambda text: text) -> tuple[str, str]:
        chosen = Allowances(agent=agent, egress_port=port, lifted=frozenset({ID}) if lifted else frozenset(), refused=frozenset() if lifted else frozenset({ID}))
        path = tmp_path / f"{agent}.sb"
        path.write_text(spoil(macos_profile.render(build([], [], [], str(canary)), "sha256:" + "0" * 64, chosen)), encoding="utf-8")
        if plugin:
            monkeypatch.setattr(codex_start, "PLUGIN", plugin)
        script = launchers.egress_run("/usr/bin/false", str(tmp_path / "none"), os.getuid(), str(snapshot), sys.executable)
        done = subprocess.run(["/bin/sh", "-c", script, "blackbox-sandbox", str(path), str(program), *args], capture_output=True, text=True, timeout=60,
                              check=False, cwd=project, env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "CODEX_HOME": str(home), "CANARY": str(canary)})
        return done.stdout, done.stderr

    return run


@pytest.fixture
def hooks_run(tmp_path):
    """Codex's hooks trusted: its record is tested in test_blackbox_codex_launch; here the plugin's reader meets a real one."""
    import json
    from plugins.blackbox.agent_hooks.observe import hook_trust
    home = tmp_path / "codex-home"
    handler = {"type": "command", "command": f"sh /x/{hook_trust.MARK} codex", "timeout": 10}
    (home / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [handler]}]}}), encoding="utf-8")
    digest = hook_trust.codex_hook_hash("pre_tool_use", None, handler)
    with (home / "config.toml").open("a", encoding="utf-8") as out:
        out.write(f'[hooks.state."{home / "hooks.json"}:pre_tool_use:0:0"]\ntrusted_hash = "{digest}"\n')


@REAL
def test_by_default_the_command_fails_and_the_terminal_says_why(start, hooks_run, proxy):
    out, said = start("codex", False, proxy, "exec", "x")
    assert "command-ran" not in out and "args: exec x" in out
    assert codex_launch.PERMISSION_NAME in said and "can not run commands" in said


@REAL
def test_after_the_yes_the_command_runs_inside_blackboxs_sandbox(start, hooks_run, proxy):
    out, said = start("codex", True, proxy, "exec", "two words", "it's")
    assert "args: --sandbox danger-full-access exec two words it's" in out and "command-ran" in out and "canary-refused" in out
    assert "Codex can not run" not in said


@REAL
def test_an_explicit_workspace_write_is_replaced_in_place(start, hooks_run, proxy):
    out, _said = start("codex", True, proxy, "exec", "-s", "workspace-write", "x y")
    assert "args: exec -s danger-full-access x y" in out and "command-ran" in out


@REAL
@pytest.mark.parametrize("case", ["no limit", "proxy away", "hooks not trusted", "read-only", "not asked", "not applied"])
def test_what_is_not_proven_keeps_codexs_own_sandbox(start, request, proxy, case):
    if case != "hooks not trusted":
        request.getfixturevalue("hooks_run")
    port = {"no limit": 0, "proxy away": 1}.get(case, proxy)
    extra = {"plugin": "/no/such/plugin"} if case == "not asked" else {}
    if case == "not applied":   # a profile that would let the canary be read is not Blackbox's sandbox
        extra["spoil"] = lambda text: "\n".join(line for line in text.splitlines() if "/canary" not in line) + "\n"
    out, said = start("codex", True, port, "exec", *(["-s", "read-only"] if case == "read-only" else []), "x", **extra)
    assert "danger-full-access" not in out and "command-ran" not in out
    assert ("canary-read" in out) is (case == "not applied")
    assert "Codex can not run commands here" in said


@REAL
def test_another_agent_is_started_as_it_was_and_told_nothing(start, proxy):
    out, said = start("claude-code", True, proxy, "exec", "x")
    assert "args: exec x" in out and "Codex" not in said
