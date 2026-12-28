"""The plugin-enable step is judged by the end state, after the agents are protected (FIX-0588, FIX-0597).

A fresh install warned "Could not run 'hermes plugins enable blackbox --no-allow-tool-override'
automatically" although the install ended with the plugin enabled. The command's own words were
thrown away (FIX-0588). On a bundled engine the command fails before it runs, and `blackbox
attach`, a later step, enables the plugin itself, so a check straight after the command still
read "not enabled" (FIX-0597). The installer's real steps run in bash with a hermes that fails and
a Python that answers whether the plugin is enabled; "attach" is the step that makes it so.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"


def _function(name: str) -> str:
    match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", INSTALL_SH.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)
    assert match is not None, name
    return match.group(0)


def _install(tmp_path: Path, attach_enables: bool) -> str:
    hermes = tmp_path / "hermes"
    hermes.write_text("#!/bin/sh\necho 'Preparing the isolated Hermes runtime…'\necho 'Is a directory (os error 21)'\nexit 1\n",
                      encoding="utf-8")
    hermes.chmod(0o755)
    enabled = tmp_path / "enabled"
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    python = tmp_path / "venv" / "bin" / "python"
    python.write_text(f"#!/bin/sh\n[ -e {enabled} ]\n", encoding="utf-8")
    python.chmod(0o755)
    step = _function("enable_and_configure").split('    step "Writing plugins.entries.blackbox')[0] + "}\n"
    attach = f"attach_all_agents() {{ {'touch ' + str(enabled) if attach_enables else ':'}; }}"
    script = "\n".join(['ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }', "heading() { :; }",
                        'own_settings_write() { "$@"; }', "put_back_lost_settings() { :; }",
                        f"HERMES_BIN={hermes} VENV_DIR={tmp_path / 'venv'} HERMES_HOME={tmp_path}",
                        _function("blackbox_plugin_enabled"), _function("confirm_plugin_enabled"), step, attach,
                        "enable_and_configure", "attach_all_agents", "confirm_plugin_enabled"])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin"}).stdout


def test_a_plugin_that_attach_enables_ends_enabled_without_a_warning(tmp_path):
    out = _install(tmp_path, attach_enables=True)
    assert "OK Plugin enabled" in out and "WARN" not in out


def test_a_plugin_still_not_enabled_at_the_end_is_warned_with_the_commands_own_words(tmp_path):
    out = _install(tmp_path, attach_enables=False)
    assert "WARN Could not run" in out and "os error 21" in out
