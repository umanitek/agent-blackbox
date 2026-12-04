"""The installer's last step: point a model-less agent at the dashboard's connect panel (2026-11-19).

Runs the real shell functions from scripts/blackbox-install.sh against a fake ``curl`` that plays
the dashboard's ``GET /api/agent-model``; detached from any terminal so nothing can prompt.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "scripts" / "blackbox-install.sh"
PLUGIN_COPY = REPO_ROOT / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
FUNCTIONS = ("agent_model_state_from_dashboard", "open_in_browser", "inside_app_bundle", "hermes_is_engine_runtime", "offer_model_connect")
HEADING = "== Hermes has no AI model connected yet"


def _function(name: str) -> str:
    match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", INSTALL_SH.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)
    assert match is not None, f"{name}() not found"
    return match.group(0)


def _run(tmp_path: Path, dashboard_body: str, incomplete: str = "false", engine_link: str = "",
         hermes_bin: str = "/opt/hermes/venv/bin/hermes") -> str:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl = bin_dir / "curl"
    curl.write_text(f"#!/bin/sh\nprintf '%s' '{dashboard_body}'\n", encoding="utf-8")
    curl.chmod(0o755)
    for tool in ("cat", "sleep", "uname", "dirname", "pwd"):
        (bin_dir / tool).symlink_to(f"/bin/{tool}" if Path(f"/bin/{tool}").exists() else f"/usr/bin/{tool}")
    script = "\n".join([
        'heading() { printf "== %s\\n" "$1"; }', 'step() { printf -- "-> %s\\n" "$1"; }',
        "BLACKBOX_MODEL_STATE_WAIT_SECONDS=2", f"BLACKBOX_INSTALL_INCOMPLETE={incomplete}",
        f"BLACKBOX_ENGINE_LINK='{engine_link}'", f"HERMES_BIN='{hermes_bin}'",
        *(_function(name) for name in FUNCTIONS), "offer_model_connect",
    ])
    done = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": str(bin_dir), "HOME": str(tmp_path)}, start_new_session=True,
                          stdin=subprocess.DEVNULL, check=False)
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_a_model_less_agent_gets_the_connect_step(tmp_path):
    out = _run(tmp_path, '{"state":"missing","fix":"hermes setup --portal"}')
    assert HEADING in out and "One step left" not in out
    assert "Coding agents Blackbox protects" in out     # they use their own models (FIX-0574)
    assert "http://127.0.0.1:9700/" in out
    assert "hermes setup --portal" in out


@pytest.mark.parametrize("body", ['{"state":"ready"}', '{"state":"unknown"}', ""])
def test_a_ready_or_unclear_agent_gets_nothing(tmp_path, body):
    assert HEADING not in _run(tmp_path, body)   # an unclear answer says nothing (LES-011)


def test_an_incomplete_install_does_not_add_the_step(tmp_path):
    assert HEADING not in _run(tmp_path, '{"state":"missing"}', incomplete="true")


@pytest.mark.parametrize("engine_link, bundled", [("/data/engine", False), ("", True)])
def test_blackboxs_own_runtime_is_never_asked_for_a_model(tmp_path, engine_link, bundled):
    """FIX-0574: when Hermes is only the engine's runtime (a caller's stable engine link, or a
    Hermes inside an app bundle) nobody chats with it: a person whose agent was a coding agent was
    told "one step left: connect your agent to an AI model"."""
    hermes_bin = "/opt/hermes/venv/bin/hermes"
    if bundled:   # a Hermes inside an app bundle (the folder must exist: it is resolved)
        folder = tmp_path / "Some.app" / "Contents" / "Resources" / "engine" / "venv" / "bin"
        folder.mkdir(parents=True)
        hermes_bin = str(folder / "hermes")
    assert _run(tmp_path, '{"state":"missing"}', engine_link=engine_link, hermes_bin=hermes_bin) == ""


def test_the_step_runs_last_and_both_installer_copies_match():
    text = INSTALL_SH.read_text(encoding="utf-8")
    assert "    next_steps\n    offer_model_connect\n}" in text
    assert PLUGIN_COPY.read_text(encoding="utf-8") == text
