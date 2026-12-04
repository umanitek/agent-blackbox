"""The hooks' local judgement loads add-ons as the dashboard does (FIX-0575).

When the dashboard is down the hooks judge in their own process, loading the installed plugin
under a stand-in package. That package was top-level, so an add-on (loaded beside the plugin)
had no parent and its documented entry, ``from ..blackbox import shields``, failed: "attempted
relative import beyond top-level package". The places and checks an add-on adds were not enforced
exactly while Blackbox was stopped. These tests run the real file in a fresh interpreter, from an
installed-style plugins folder holding the plugin and one add-on.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from plugins.blackbox.kernel import addons

PLUGIN = Path(__file__).resolve().parents[2] / "plugins" / "blackbox"
ADDON = '''
from ..blackbox import shields          # the plugin's documented entry, as in the dashboard

def register(registrar):
    registrar.protect_places(["/example-addon/secret/*"])
'''
PROBE = '''
import importlib.util, json, sys
sys.path.append(sys.argv[2])                        # Hermes' own modules, importable in an install
spec = importlib.util.spec_from_file_location("judge_here_runner", sys.argv[1])
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)                     # as the hook runs it: no package of its own
try:
    runner.judge_here({})                           # loads the installed plugin the way it judges
except Exception:
    pass                                            # an empty body may not judge; the load is what counts
events = next(m for m in sys.modules if m.endswith(".agent_hooks.protect.events"))
name = events[: -len(".agent_hooks.protect.events")]
shields = __import__(name + ".shields", fromlist=["all_shields"])
shields.all_shields()                               # the registry's first use loads the add-ons
extensions = sys.modules[name + ".shields.extensions"]
print(json.dumps({"problems": [p.split(":")[0] for p in extensions.problems()], "providers": extensions.providers()}))
'''


def _installed(tmp_path: Path) -> Path:
    plugins = tmp_path / "plugins"
    shutil.copytree(PLUGIN, plugins / "blackbox",
                    ignore=shutil.ignore_patterns("__pycache__", "target", "node_modules", "src-tauri", "*.rs"))
    addon = plugins / "example_addon"
    addon.mkdir()
    (addon / "__init__.py").write_text(ADDON, encoding="utf-8")
    (addon / addons.MANIFEST).write_text(json.dumps({"extends": "blackbox"}), encoding="utf-8")
    return plugins / "blackbox"


def test_an_addon_that_imports_the_plugin_by_its_entry_loads_in_the_local_judgement(tmp_path):
    plugin = _installed(tmp_path)
    runner = tmp_path / "hooks" / "judge_here.py"
    runner.parent.mkdir()
    shutil.copy(plugin / "agent_hooks" / "protect" / "judge_here.py", runner)
    (runner.parent / "judge-here.json").write_text(json.dumps({"plugin": str(plugin)}), encoding="utf-8")
    done = subprocess.run([sys.executable, "-I", "-c", PROBE, str(runner), str(PLUGIN.parents[1])],
                          capture_output=True,
                          text=True, timeout=120, check=False, cwd=tmp_path,
                          env={"HOME": str(tmp_path), "HERMES_HOME": str(tmp_path / "hermes"),
                               "BLACKBOX_HOME": str(tmp_path / "bb"), "PATH": "/usr/bin:/bin"})
    assert done.returncode == 0, done.stderr[-2000:]
    loaded = json.loads(done.stdout.strip().splitlines()[-1])
    assert loaded == {"problems": [], "providers": ["example_addon"]}
