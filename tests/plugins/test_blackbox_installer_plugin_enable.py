"""The plugin-enable step is judged by the end state, not the exit status alone (FIX-0588).

A fresh install warned "Could not run 'hermes plugins enable blackbox --no-allow-tool-override'
automatically" although the plugin was enabled (the same command by hand: "already enabled"), and
the command's own words were thrown away. The installer's real step runs in bash with a hermes that
fails and a Python that answers whether the plugin is enabled.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"


def _function(name: str) -> str:
    match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", INSTALL_SH.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)
    assert match is not None, name
    return match.group(0)


def _enable_step(tmp_path: Path, enabled_after: bool) -> str:
    hermes = tmp_path / "hermes"
    hermes.write_text("#!/bin/sh\necho 'Preparing the isolated Hermes runtime…'\necho 'timed out preparing'\nexit 1\n", encoding="utf-8")
    hermes.chmod(0o755)
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    python = tmp_path / "venv" / "bin" / "python"
    python.write_text(f"#!/bin/sh\nexit {0 if enabled_after else 1}\n", encoding="utf-8")
    python.chmod(0o755)
    step = _function("enable_and_configure").split('    step "Writing plugins.entries.blackbox')[0] + "}\n"
    script = "\n".join(['ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }', "heading() { :; }",
                        f"HERMES_BIN={hermes} VENV_DIR={tmp_path / 'venv'} HERMES_HOME={tmp_path}",
                        _function("blackbox_plugin_enabled"), step, "enable_and_configure"])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin"}).stdout


def test_a_plugin_enabled_in_the_end_reads_enabled_without_a_warning(tmp_path):
    out = _enable_step(tmp_path, enabled_after=True)
    assert "OK Plugin enabled" in out and "WARN" not in out


def test_a_plugin_still_not_enabled_is_warned_with_the_commands_own_words(tmp_path):
    out = _enable_step(tmp_path, enabled_after=False)
    assert "WARN Could not run" in out and "timed out preparing" in out
