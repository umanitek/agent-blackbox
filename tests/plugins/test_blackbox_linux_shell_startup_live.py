"""DEC-261 on a REAL Linux kernel: the profile Python renders, run by the real launcher, lets a sandboxed program write
the shell's own start files only where shell-startup allows, and never the editors' (security review of the 1.9.1
everyday sandbox: the real-kernel test for b76066e71a, with G2).

The unit tests (``test_blackbox_linux_shell_startup_open.py``) read the profile's text; this one proves its effect. It
renders the profile from the person's settings through the production ``permissions.allowances()``, hands it to
``blackbox-sandbox run``, and has a program inside append to ``~/.bashrc``, ``~/.zshrc`` and ``~/.vimrc``:

* allowed: both shell files take the line, ``~/.vimrc`` refuses it and keeps its text, and a NEW file in an editor's
  or fish's start folder (``~/.config/nvim/``, ``~/.config/fish/conf.d/``) is refused (J4: a folder write);
* blocked or asked (J4: ask mode; a profile is fixed when the agent starts): all three refuse it;
* a ``~/.bashrc`` linked to an agent's hook settings stays refused, through the link and directly (J1/J4).

The gate (a launcher, user namespaces, ``BLACKBOX_REQUIRE_SANDBOX_LIVE=1`` turning a skip into a failure, and why the
live lane runs this file directly) is ``tests/plugins/_blackbox_linux_live.py``.
"""

from __future__ import annotations

import functools
import os
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions.model import Mode, Rule, Settings
from plugins.blackbox.shields.files.sandbox.platform.linux import closing, probe, profile
from tests.plugins._blackbox_linux_live import live_launcher

LINE = "echo from-the-agent"
WRITES = ".bashrc .zshrc .vimrc"


@pytest.fixture
def launcher() -> str:
    return live_launcher()


@pytest.fixture
def home(tmp_path, monkeypatch, launcher):
    home = Path(os.path.realpath(tmp_path)) / "home"
    home.mkdir()
    for name in WRITES.split():
        (home / name).write_text("# the person's\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", functools.partial(probe.probe, launcher))   # render asks THIS launcher
    return home


def _run_inside(launcher: str, home: Path, mode: Mode, writes: str = WRITES) -> dict[str, str]:
    """Render from settings with shell-startup at *mode*, run the appends inside; each file's text after."""
    allowed = permissions.allowances(Settings(rules=(Rule(closing.SHELL_STARTUP_PERMISSION, mode),)), "claude-code", str(home))
    folder = home / ".hermes" / "blackbox" / "sandbox"   # where the plugin writes policies: the launcher refuses one elsewhere
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy = folder / "agent.policy"
    policy.write_text(profile.render(sandbox.policy(ShieldMode(enabled=True)), "sha256:00", allowed, str(home)), encoding="utf-8")
    script = f'for f in {writes}; do {LINE} >> "$HOME/$f" 2>/dev/null && echo "$f wrote" || echo "$f refused"; done'
    done = subprocess.run([launcher, "run", "--policy", str(policy), "--", "/bin/sh", "-c", script], cwd=str(home),
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, (done.returncode, done.stdout, done.stderr)
    return {name: (home / name).read_text(encoding="utf-8") if (home / name).exists() else "" for name in writes.split()} | {"said": done.stdout}


def test_where_shell_startup_allows_the_shell_files_take_the_line_and_vimrc_refuses_it(launcher, home):
    after = _run_inside(launcher, home, Mode.ALLOW)
    assert "from-the-agent" in after[".bashrc"] and "from-the-agent" in after[".zshrc"], after
    assert after[".vimrc"] == "# the person's\n" and ".vimrc refused" in after["said"], after


@pytest.mark.parametrize("mode", [Mode.BLOCK, Mode.ASK], ids=["blocked", "asked"])
def test_where_shell_startup_is_blocked_or_asked_every_start_file_refuses_the_line(launcher, home, mode):
    after = _run_inside(launcher, home, mode)
    for name in WRITES.split():
        assert after[name] == "# the person's\n" and f"{name} refused" in after["said"], (name, after)


def test_a_bashrc_linked_to_an_agents_hook_settings_stays_refused_where_shell_startup_allows(launcher, home):
    """Security review of the Linux everyday branch (round 3) (High): a planted ``~/.bashrc -> ~/.claude/settings.json`` must
    not open the hook settings. Written through the link and directly, both are refused and the settings keep their
    text; a plain shell file still takes the line."""
    hooks = home / ".claude" / "settings.json"
    hooks.parent.mkdir()
    hooks.write_text('{"hooks": "the person\'s"}\n', encoding="utf-8")
    (home / ".bashrc").unlink()
    (home / ".bashrc").symlink_to(hooks)
    after = _run_inside(launcher, home, Mode.ALLOW, writes=".bashrc .claude/settings.json .zshrc")
    assert hooks.read_text(encoding="utf-8") == '{"hooks": "the person\'s"}\n', after
    assert ".bashrc refused" in after["said"] and ".claude/settings.json refused" in after["said"], after
    assert "from-the-agent" in after[".zshrc"], after


def test_where_shell_startup_allows_a_new_file_in_a_start_folder_is_still_refused(launcher, home):
    """J4: a folder write. The opening is the shell's own files, never a folder: a new file in an editor's start folder
    or in fish's ``conf.d`` (which fish runs at every start) is refused."""
    for folder in (".config/nvim", ".config/fish/conf.d"):
        (home / folder).mkdir(parents=True)
    writes = ".config/nvim/init.lua .config/fish/conf.d/agent.fish .zshrc"
    after = _run_inside(launcher, home, Mode.ALLOW, writes=writes)
    assert ".config/nvim/init.lua refused" in after["said"] and ".config/fish/conf.d/agent.fish refused" in after["said"], after
    assert not (home / ".config/fish/conf.d/agent.fish").exists() and not (home / ".config/nvim/init.lua").exists(), after
    assert "from-the-agent" in after[".zshrc"], after
