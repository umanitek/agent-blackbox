"""The OpenClaw bundle loads through a TypeScript plugin host's synchronous require (BB-LINUX-130 review).

OpenClaw, like many TypeScript plugin hosts, can load a plugin with jiti's synchronous ``require``. jiti turns the
ESM bundle into CommonJS, where a top-level ``await`` is a syntax error ("await is only valid in async functions"),
so the whole plugin would fail to load on every OS. ``test_blackbox_openclaw_bundle`` loads the bundle with
native ``import()``, which accepts a top-level await and so can not see this.

The test loads ``integrations/openclaw/dist/index.js`` with jiti (the version in the repository's node_modules),
``openclaw/plugin-sdk/plugin-entry`` mapped to a stand-in, registers the plugin, and checks every hook the manifest
names is registered.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BRIDGE = REPO / "integrations" / "openclaw"
BUNDLE = BRIDGE / "dist" / "index.js"

STAND_IN = "module.exports = { definePluginEntry: (entry) => entry };\n"

SYNC_LOAD = """
const { createJiti } = require(process.env.BLACKBOX_TEST_JITI);
const jiti = createJiti(__filename, { alias: { "openclaw/plugin-sdk/plugin-entry": process.env.BLACKBOX_TEST_STAND_IN },
                                      moduleCache: false, fsCache: false });
const loaded = jiti(process.env.BLACKBOX_TEST_BUNDLE);   // the synchronous require
const entry = loaded.default ?? loaded;
const hooks = [];
const api = { on: (name) => hooks.push(name), logger: { debug() {}, info() {}, warn() {}, error() {} },
              pluginConfig: { blackboxHome: process.env.BLACKBOX_TEST_HOME, dkgUrl: "http://127.0.0.1:9", dashboardUrl: "" } };
entry.register(api);
console.log(JSON.stringify({ id: entry.id, hooks }));
process.exit(0);
"""


def _jiti(node: str) -> str | None:
    found = subprocess.run([node, "-p", "require.resolve('jiti')"], cwd=str(REPO), capture_output=True, text=True,
                           timeout=60, check=False)
    return found.stdout.strip() if found.returncode == 0 else None


def test_the_bundle_loads_through_jitis_synchronous_require_and_registers_every_hook(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed here (CI has it)")
    jiti = _jiti(node)
    if jiti is None:
        pytest.skip("jiti is not in node_modules (npm install in the checkout)")
    (tmp_path / "stand-in.cjs").write_text(STAND_IN, encoding="utf-8")
    (tmp_path / "load.cjs").write_text(SYNC_LOAD, encoding="utf-8")
    env = {"PATH": str(Path(node).parent), "HOME": str(tmp_path), "BLACKBOX_TEST_JITI": jiti,
           "BLACKBOX_TEST_STAND_IN": str(tmp_path / "stand-in.cjs"), "BLACKBOX_TEST_BUNDLE": str(BUNDLE),
           "BLACKBOX_TEST_HOME": str(tmp_path / "blackbox")}
    result = subprocess.run([node, str(tmp_path / "load.cjs")], capture_output=True, text=True, timeout=120,
                            check=False, env=env, cwd=str(tmp_path))
    assert result.returncode == 0, result.stderr[-1500:]
    loaded = json.loads(result.stdout.strip().splitlines()[-1])
    manifest = json.loads((BRIDGE / "openclaw.plugin.json").read_text(encoding="utf-8"))
    assert loaded["id"] == manifest["id"] == "blackbox"
    assert sorted(loaded["hooks"]) == sorted(manifest["hooks"]["registers"])
