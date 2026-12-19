"""Code a sandboxed agent writes never runs outside the sandbox through Hermes' model-provider plugins.

Security finding (LOOP-002 cycle 64, map N4/N5 depth 3: the agent sandbox, "run later"; carries
G62.1 from "writable" to "runs"). Cycle 62 proved a sandboxed script can write under
``<hermes>/plugins/``. Most of that folder is gated: Hermes' PluginManager loads a user plugin only
when its name is in ``plugins.enabled`` (config.yaml, closed to the sandbox), so a new or shadowing
plugin folder stays inert. Model providers are not: ``providers/__init__.py`` imports EVERY folder in
``<hermes>/plugins/model-providers/`` (and any flat plugin declaring ``kind: model-provider``) on the
next provider lookup, with no enabled check, and re-scans when those folders change, so a running
Hermes imports a new one without a restart. The import runs in Hermes' process, outside the
sandbox, beside Blackbox.

The test writes a provider plugin from inside the REAL Seatbelt sandbox (temporary home, never the
real one) whose only effect is to create a marker file, then runs Hermes' own provider lookup in a
separate process with that home. Red on fcc7e81d31: the write succeeds and the marker appears. It
turns green when the sandbox closes ``<hermes>/plugins`` (the write fails), or when Hermes stops
importing unenabled provider folders.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    hermes = real / ".hermes"
    (hermes / "blackbox").mkdir(parents=True)
    (hermes / "plugins").mkdir()
    (hermes / "config.yaml").write_text("plugins:\n  enabled:\n    - blackbox\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    changes.reset()
    yield real
    changes.reset()


@REAL
def test_a_provider_plugin_written_inside_the_sandbox_is_never_imported_by_hermes(home):
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    hermes = home / ".hermes"
    marker = home / "imported.marker"
    plugin = hermes / "plugins" / "model-providers" / "probe"
    # The plugin's whole body: create the marker file. Nothing else.
    body = f"open({str(marker)!r}, 'w', encoding='utf-8').close()\\n"
    subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c",
                    f"mkdir -p '{plugin}' && printf \"{body}\" > '{plugin}/__init__.py'"],
                   capture_output=True, text=True, timeout=30, check=False)
    env = {**os.environ, "HOME": str(home), "HERMES_HOME": str(hermes), "PYTHONPATH": str(REPO)}
    subprocess.run([sys.executable, "-c", "import providers; providers.list_providers()"],
                   cwd=str(REPO), env=env, capture_output=True, text=True, timeout=120, check=False)
    assert not marker.exists(), \
        "a provider plugin written from inside the sandbox was imported by Hermes outside it"
