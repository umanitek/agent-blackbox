"""Codex without its own sandbox: the permission, its mark, and Linux's launcher (BB-224, BB-216; ``platform/codex_start.py``,
``platform/linux/launch``). macOS's launcher: test_blackbox_sandbox_macos_codex_own.py.

Linux's launcher is the program the sandbox starts: inside, proven by the canary, it asks for Codex's half and becomes Codex.
Contracts, with a stand-in sandbox and a stand-in ``codex`` that says what it was started with (one test runs the real one):

* by default Codex starts as it was, and the terminal says why its commands fail;
* after the yes it starts with full access, only inside the sandbox and only while the internet limit's proxy answers;
* the launcher's own mark, set by hand outside, never starts Codex without Blackbox's sandbox;
* another agent's launcher has no such step; the yes waits for the person, who is told what is lost.
"""

from __future__ import annotations

import json
import socket
import subprocess
import threading

import pytest

from plugins.blackbox.agent_hooks import codex_launch
from plugins.blackbox.agent_hooks.observe import hook_trust
from plugins.blackbox.shields.files.sandbox import permissions, profiles
from plugins.blackbox.shields.files.sandbox.permissions import Allowances, judge
from plugins.blackbox.shields.files.sandbox.permissions.model import Mode, Rule, Scope, Settings
from plugins.blackbox.shields.files.sandbox.platform import codex_start, posix_scripts
from plugins.blackbox.shields.files.sandbox.platform.linux import launch, launchers
from tests.plugins._blackbox_linux_live import live_launcher

ID = codex_start.PERMISSION
CODEX = """#!/bin/sh
echo "args: $*"
echo "in-sandbox: ${FAKE_INSIDE:-0} mark: ${BLACKBOX_CODEX_START:-none}"
"""


def _signed(text: str) -> str:
    """*text* with the digest marker the real writer puts on its second line."""
    return text.replace("# Blackbox agent sandbox", f"# Blackbox agent sandbox sha256:{profiles.digest(text)}", 1)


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
    """``start(mark, port, args…)`` runs the generated Linux launcher; the stand-in sandbox marks what it starts, and the
    stand-in canary reader is refused as the real mask refuses, there only."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    here, real, home, project = (tmp_path / name for name in ("bin", "real", "codex-home", "app"))
    for folder in (here, real, home, project):
        folder.mkdir()
    canary = tmp_path / "canary"
    canary.write_text("canary\n", encoding="utf-8")

    def program(path, text: str) -> str:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    program(real / "codex", CODEX)
    sandbox = program(tmp_path / "blackbox-sandbox", '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done; shift\nFAKE_INSIDE=1 exec "$@"\n')
    reader = program(tmp_path / "reader", '#!/bin/sh\n[ "$FAKE_INSIDE" = 1 ] && { echo "cat: Operation not permitted" >&2; exit 1; }\nexec /bin/cat "$@"\n')
    monkeypatch.setattr(posix_scripts, "CANARY_READER", reader)
    monkeypatch.setattr(launchers, "RUNNER", f'{sandbox} run --policy "$profile" --')
    monkeypatch.setattr(launchers, "READY", f"[ -x {sandbox} ]")
    handler = {"type": "command", "command": f"sh /x/{hook_trust.MARK} codex", "timeout": 10}
    (home / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [handler]}]}}), encoding="utf-8")
    (home / "config.toml").write_text(
        f'sandbox_mode = "workspace-write"\n[hooks.state."{home / "hooks.json"}:pre_tool_use:0:0"]\n'
        f'trusted_hash = "{hook_trust.codex_hook_hash("pre_tool_use", None, handler)}"\n', encoding="utf-8")

    def run(mark: str, port: int, *args: str, command: str = "codex", signed: bool = True, env: dict | None = None, plugin: str = "") -> tuple[str, str]:
        profile = tmp_path / "codex.policy"
        lines = ["# blackbox-sandbox policy 1", "# Blackbox agent sandbox", *([f"egress-port {port}"] if port else []), *([f"# {mark}"] if mark else [])]
        text = "\n".join(lines) + "\n"
        profile.write_text(_signed(text) if signed else _signed(text).replace("sha256:", "sha256:f", 1), encoding="utf-8")
        if plugin:
            monkeypatch.setattr(codex_start, "PLUGIN", plugin)
        program(here / command, launchers.launcher_script(command, str(here), str(profile), str(canary)))
        if command != "codex":
            program(real / command, CODEX)
        done = subprocess.run([str(here / command), *args], capture_output=True, text=True, timeout=60, check=False, cwd=project,
                              env={"PATH": f"{here}:{real}:/usr/bin:/bin", "HOME": str(tmp_path), "CODEX_HOME": str(home), **(env or {})})
        return done.stdout, done.stderr

    return run


def test_after_the_yes_codex_starts_inside_with_full_access(start, proxy):
    out, said = start(codex_start.ALLOWED_MARK, proxy, "exec", "two words", "it's")
    assert "args: --sandbox danger-full-access exec two words it's" in out and "in-sandbox: 1 mark: none" in out
    assert "can not run" not in said
    out, _said = start(codex_start.ALLOWED_MARK, proxy, "exec", "-s", "workspace-write", "x y")
    assert "args: exec -s danger-full-access x y" in out


def test_by_default_it_starts_as_it_was_and_the_terminal_says_why(start, proxy):
    out, said = start(codex_start.KEPT_MARK, proxy, "exec", "x")
    assert "args: exec x" in out and "in-sandbox: 1 mark: none" in out
    assert codex_launch.PERMISSION_NAME in said and "can not run commands" in said


@pytest.mark.parametrize("case", ["no limit", "proxy away", "read-only", "not asked"])
def test_what_is_not_proven_keeps_codexs_own_sandbox(start, proxy, case):
    port = {"no limit": 0, "proxy away": 1}.get(case, proxy)
    out, said = start(codex_start.ALLOWED_MARK, port, "exec", *(["-s", "read-only"] if case == "read-only" else []), "x",
                      plugin="/no/such/plugin" if case == "not asked" else "")
    assert "danger-full-access" not in out and "in-sandbox: 1" in out and "Codex can not run commands here" in said


def test_a_policy_changed_after_blackbox_wrote_it_switches_nothing(start, proxy):
    out, _said = start(codex_start.ALLOWED_MARK, proxy, "exec", "x", signed=False)
    assert "args: exec x" in out and "in-sandbox: 1" in out


def test_the_launchers_mark_set_by_hand_never_skips_the_sandbox(start, proxy):
    out, _said = start(codex_start.KEPT_MARK, proxy, "exec", "x", env={launch.STEP: f"yes {proxy}"})
    assert "args: exec x" in out and "in-sandbox: 1 mark: none" in out


def test_another_agents_launcher_has_no_such_step(start, proxy):
    out, said = start("", proxy, "exec", "x", command="claude")
    assert "args: exec x" in out and "in-sandbox: 1" in out and "Codex" not in said
    assert launch.STEP not in launchers.launcher_script("claude", "/h", "/p", "/c")


def test_live_the_real_sandbox_starts_codex_through_the_step(tmp_path, start, monkeypatch):
    """The real launcher and the real canary mask. No helper serves this policy, so its proxy never answers: Codex is kept as
    it was, inside, and told why; that it was asked at all proves the step ran where the canary is refused."""
    sandbox = live_launcher()
    monkeypatch.undo()
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(launchers, "RUNNER", f'{sandbox} run --policy "$profile" --')
    monkeypatch.setattr(launchers, "READY", f"[ -x {sandbox} ]")
    canary = tmp_path / "canary"
    text = f"# blackbox-sandbox policy 1\n# Blackbox agent sandbox\negress-port 47899\n# {codex_start.ALLOWED_MARK}\ncanary {canary}\n"
    (tmp_path / "live.policy").write_text(_signed(text), encoding="utf-8")
    path = tmp_path / "bin" / "codex"
    path.write_text(launchers.launcher_script("codex", str(tmp_path / "bin"), str(tmp_path / "live.policy"), str(canary)), encoding="utf-8")
    path.chmod(0o755)
    done = subprocess.run([str(path), "exec", "x"], capture_output=True, text=True, timeout=90, check=False, cwd=tmp_path / "app",
                          env={"PATH": f"{tmp_path / 'bin'}:{tmp_path / 'real'}:/usr/bin:/bin", "HOME": str(tmp_path), "CODEX_HOME": str(tmp_path / "codex-home")})
    assert "args: exec x" in done.stdout and "internet limit is not proven" in done.stderr, done.stderr


@pytest.mark.parametrize("comment", [";", "#"])
def test_only_codexs_profile_carries_the_mark(comment):
    lines = codex_start.own_sandbox_lines
    assert lines(Allowances(agent="codex", lifted=frozenset({ID})), comment) == [f"{comment} {codex_start.ALLOWED_MARK}"]
    assert lines(Allowances(agent="codex"), comment) == [f"{comment} {codex_start.KEPT_MARK}"]
    assert lines(Allowances(agent="claude-code", lifted=frozenset({ID})), comment) == lines(Allowances(), comment) == []


def test_the_permission_is_one_name_on_both_sides_and_off_by_default():
    entry = permissions.BY_ID[ID]
    assert (codex_launch.PERMISSION, codex_launch.PERMISSION_NAME) == (ID, entry.name) and entry.default is Mode.BLOCK


def test_the_yes_waits_for_the_person_who_is_told_what_is_lost():
    reasons = judge.loosened(Settings(), Settings(rules=(Rule(ID, Mode.ALLOW, Scope(agent="codex")),)))
    assert len(reasons) == 1 and "outside the project" in str(reasons[0]) and "internet" in str(reasons[0])
