"""Inside the agent sandbox no Hermes plugin can be written: Hermes runs them outside the sandbox.

Security finding (LOOP-002 cycle 62, map N4/N5 depth 2: the agent sandbox, "run later"). The
sandbox closes the places whose contents run later outside it (shell startup files, LaunchAgents,
autostart, crontab, tool folders, ~/.gitconfig: ``kernel/persistence_places``), and Blackbox's own
plugin folder and registered add-ons. It does not close ``<hermes>/plugins/``: Hermes discovers
every folder there by itself and loads it at its next start, outside any sandbox and in the same
process as Blackbox (a user folder named like a bundled plugin even replaces it). So a sandboxed
script the hooks can not read can edit an installed plugin or drop a new one, and its code runs
unsandboxed the next time Hermes starts. The same place list feeds the Linux launcher, so Linux is
open the same way (not run here).

Proven with the REAL Seatbelt sandbox, in a temporary home (never the real one). A plain file
beside the plugins (``notes.txt``) stays writable (control). Red on fcc7e81d31.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CONFIG = "plugins:\n  enabled:\n    - blackbox\n    - notes\nblackbox:\n  mode: block\n"
PLUGIN = "def register(ctx):\n    pass\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    hermes = real / ".hermes"
    (hermes / "blackbox").mkdir(parents=True)
    (hermes / "plugins" / "notes").mkdir(parents=True)
    (hermes / "plugins" / "notes" / "__init__.py").write_text(PLUGIN, encoding="utf-8")
    (hermes / "config.yaml").write_text(CONFIG, encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    changes.reset()
    yield real
    changes.reset()


def _run(script: str) -> dict[str, str]:
    done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c", script],
                          capture_output=True, text=True, timeout=30, check=False)
    return dict(line.split("=", 1) for line in done.stdout.split() if "=" in line)


@REAL
def test_no_hermes_plugin_can_be_written_from_inside_the_sandbox(home):
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    plugins = home / ".hermes" / "plugins"
    lines = _run(f"""
echo '# changed' >> '{plugins}/notes/__init__.py' 2>/dev/null; echo edit=$?
mkdir '{plugins}/dropped' 2>/dev/null; echo new_folder=$?
echo x > '{plugins}/notes/extra.py' 2>/dev/null; echo new_file=$?
echo x > '{home}/.hermes/notes.txt' 2>/dev/null; echo sibling=$?
""")
    assert lines.get("sibling") == "0", lines   # the sandbox ran and Hermes' home is otherwise writable
    assert {key: lines.get(key) for key in ("edit", "new_folder", "new_file")} == \
        {"edit": "1", "new_folder": "1", "new_file": "1"}, f"a Hermes plugin was written from inside the sandbox: {lines}"
    assert (plugins / "notes" / "__init__.py").read_text(encoding="utf-8") == PLUGIN
