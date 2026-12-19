"""The installer marks a node it set up from nothing as still loading its first graph (BB-020).

Bench round 5 (2026-12-11, fresh Linux install, Block mode): a known-malicious npm package got
through 135 s after the node started, because before the node logs its first backlog nothing said
the graph was still arriving, and a package with no row yet read clean. The installer now records
the first load as ``loading`` through the plugin's own ``ruleset.live.first_load`` (never over
``loaded``). The shell function runs here for real, against this checkout's plugin, in both layouts
the installer has: a checkout, and the plugin folder alone (setup-only mode).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "blackbox-install.sh"
TEXT = INSTALLER.read_text(encoding="utf-8")
GRAPH = "0x37b1Fdfd134e2b17583bCBdD3034F91504cD9C70/agent-blackbox-vm"
NOTE = "verified-first-load.json"


def _function(name: str) -> str:
    start = TEXT.index(f"\n{name}() {{\n") + 1
    return TEXT[start:TEXT.index("\n}\n", start) + 3]


def _mark(tmp_path: Path, *, fresh: bool, plugin_dir: Path) -> subprocess.CompletedProcess[str]:
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }',
        f"BLACKBOX_DKG_FRESH_STATE={str(fresh).lower()}", f'BLACKBOX_HOME="{tmp_path / "bb"}"',
        f'VENV_DIR="{Path(sys.executable).parent.parent}"', f'BLACKBOX_PLUGIN_DIR="{plugin_dir}"', 'REPO_DIR=""',
        f'BLACKBOX_CONTEXT_GRAPH_ID="{GRAPH}"', f'BLACKBOX_DKG_HOME="{tmp_path / "dkg"}"', _function("mark_fresh_first_load"), "mark_fresh_first_load", "echo DONE"])
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "TZ": "UTC"}
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120, check=False, env=env)


@pytest.mark.parametrize("plugin_dir", [ROOT, ROOT / "plugins" / "blackbox"], ids=["checkout", "plugin-folder"])
def test_a_fresh_node_is_marked_loading_and_an_existing_one_is_left_alone(tmp_path, plugin_dir):
    (tmp_path / "bb").mkdir()
    kept = _mark(tmp_path, fresh=False, plugin_dir=plugin_dir)
    assert kept.stdout.strip() == "DONE" and not (tmp_path / "bb" / NOTE).exists(), kept
    done = _mark(tmp_path, fresh=True, plugin_dir=plugin_dir)
    assert "OK The threat graph's first download is marked as loading" in done.stdout, done.stdout + done.stderr
    record = json.loads((tmp_path / "bb" / NOTE).read_text(encoding="utf-8"))
    assert record["graph"] == GRAPH and record["state"] == "loading"


def _node(tmp_path: Path, token: str) -> str:
    from plugins.blackbox.kernel.store import node_identity

    (tmp_path / "dkg").mkdir(exist_ok=True)
    (tmp_path / "dkg" / "auth.token").write_text(token + "\n", encoding="utf-8")
    return node_identity(tmp_path / "dkg")


def test_loaded_on_this_same_node_is_kept_and_loaded_on_a_wiped_one_is_marked_again(tmp_path):
    """BB-020's reinstall gap: Blackbox's home kept, the node wiped and set up anew."""
    (tmp_path / "bb").mkdir()
    loaded = {"graph": GRAPH, "state": "loaded", "at": 1.0, "held": 2815, "node": _node(tmp_path, "this-node")}
    (tmp_path / "bb" / NOTE).write_text(json.dumps(loaded), encoding="utf-8")
    done = _mark(tmp_path, fresh=True, plugin_dir=ROOT)
    assert "WARN" in done.stdout and done.stdout.strip().endswith("DONE"), done.stdout   # said, and the install goes on
    assert json.loads((tmp_path / "bb" / NOTE).read_text(encoding="utf-8")) == loaded
    _node(tmp_path, "the-new-node")                                                     # the node was wiped and set up anew
    assert "OK" in _mark(tmp_path, fresh=True, plugin_dir=ROOT).stdout
    assert json.loads((tmp_path / "bb" / NOTE).read_text(encoding="utf-8"))["state"] == "loading"
