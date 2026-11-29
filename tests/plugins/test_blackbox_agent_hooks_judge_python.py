"""The hook launcher runs a Python that can read the person's config (FIX-PENDING-11969d).

On a bundled engine the launcher's first Python was a bare interpreter that could not import the
plugin's YAML library. While the dashboard did not answer, the runner's local judgement then read
no config and judged on the defaults (Audit), so every call passed in Block mode. The launcher now
puts first the Pythons proven to import that library — here the virtual environment holding it,
ahead of a bare ``sys.executable`` that cannot.
"""

from __future__ import annotations

import os
import subprocess
import sys
import types
import venv

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks import judge_python

LIBRARY = "blackbox_probe_yaml"


@pytest.fixture
def bundled_layout(tmp_path, monkeypatch):
    """A venv holding the YAML library and a bare interpreter beside it that cannot import it."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox-home"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes-home"))
    engine_venv = tmp_path / "engine" / "venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(engine_venv)
    site = next(engine_venv.glob("lib/python*/site-packages"))
    (site / f"{LIBRARY}.py").write_text("print('library loaded')\n", encoding="utf-8")
    bare = tmp_path / "engine" / "tools" / "python3"
    bare.parent.mkdir(parents=True)
    bare.write_text(f"#!/bin/sh\nexec {sys.executable} -I \"$@\"\n", encoding="utf-8")   # no site of the venv
    bare.chmod(0o755)
    library = types.ModuleType(LIBRARY)
    library.__file__ = str(site / f"{LIBRARY}.py")
    monkeypatch.setattr(judge_python, "_library", lambda: library)
    monkeypatch.setattr(sys, "executable", str(bare))
    judge_python._proven.cache_clear()
    yield engine_venv
    judge_python._proven.cache_clear()


def test_the_launcher_runs_a_python_that_imports_the_config_library(bundled_layout):
    launcher = agent_hooks._python()
    done = subprocess.run([str(launcher), "-c", f"import {LIBRARY}"], capture_output=True, text=True,
                          timeout=60, check=False, env={**os.environ, "PATH": "/usr/bin:/bin"})
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "library loaded"


def test_a_python_that_cannot_import_it_is_not_named_while_one_that_can_exists(bundled_layout):
    assert judge_python.judgement_pythons() == [str(bundled_layout / "bin" / "python3")]
