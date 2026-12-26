"""An OpenClaw that loads no Blackbox plugin is never called attached or protected (BB-215).

A Hermes plugin-catalog install holds only ``plugins/blackbox``: Hermes stages that one folder of the repository, and the
OpenClaw plugin lives outside it (``integrations/openclaw``). Attach then switches Blackbox on in OpenClaw's config with
nothing for OpenClaw to load. ``blackbox status`` listed that workspace as attached, ``blackbox attach`` said
"Protected", and the dashboard named no unprotected agent. The first test runs that install's exact shape in its own
process; the others hold the same contract for a load path that has gone, and for the ways Blackbox really is loaded.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

REPO = Path(__file__).resolve().parents[2]
BRIDGE = REPO / "integrations" / "openclaw"
attach = load_blackbox("attach")
cli = load_blackbox("cli")

#: Runs in a process of its own, as the installed plugin (argv: the plugin folder, the OpenClaw workspace).
CATALOG_RUN = """
import contextlib, importlib, importlib.util, io, json, sys
from pathlib import Path
plugin, workspace = Path(sys.argv[1]), Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("installed_blackbox", plugin / "__init__.py", submodule_search_locations=[str(plugin)])
module = importlib.util.module_from_spec(spec)
sys.modules["installed_blackbox"] = module
spec.loader.exec_module(module)
attach, cli = (importlib.import_module("installed_blackbox." + name) for name in ("attach", "cli"))
said = []
def run(step):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = step()
    said.append([code, out.getvalue()])
command = importlib.import_module("installed_blackbox.attach.command")
for _ in range(2):   # the second run finds its own entry already there
    run(lambda: command._print_attach_report(attach.attach_named([workspace]), dry_run=False))
run(cli.attach.print_attached_targets)
print(json.dumps({"said": said, "unprotected": attach.coverage()["unprotected"], "errors": attach.protect_all()["errors"]}))
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch) -> Path:
    home = tmp_path / "home"
    folder = home / ".openclaw"
    folder.mkdir(parents=True)
    (folder / "openclaw.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    return folder


def _status(capsys) -> str:
    capsys.readouterr()
    cli.attach.print_attached_targets()
    return capsys.readouterr().out


def _unprotected() -> list[str]:
    return [row["target"] for row in attach.coverage()["unprotected"] if row["kind"] == "openclaw"]


def test_a_catalog_install_says_openclaw_is_not_protected(tmp_path):
    home = tmp_path / "home"
    hermes, folder = home / ".hermes", home / ".openclaw"
    plugin = hermes / "plugins" / "blackbox"   # what `hermes plugins install blackbox` puts there: this folder, nothing beside it
    shutil.copytree(REPO / "plugins" / "blackbox", plugin,
                    ignore=shutil.ignore_patterns("__pycache__", "node_modules", "target", "static", "docs"))
    folder.mkdir()
    (folder / "openclaw.json").write_text("{}", encoding="utf-8")
    (hermes / "config.yaml").write_text("{}\n", encoding="utf-8")
    env = {"HOME": str(home), "HERMES_HOME": str(hermes), "BLACKBOX_HOME": str(hermes / "blackbox"),
           "PATH": os.environ["PATH"], "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"}

    done = subprocess.run([sys.executable, "-c", CATALOG_RUN, str(plugin), str(folder)], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=120, check=False)

    assert done.returncode == 0, done.stderr[-2000:]
    answer = json.loads(done.stdout.splitlines()[-1])
    first, again, (_, status) = answer["said"]
    for code, printed in (first, again):
        assert code == 1 and "NOT protected" in printed, printed
        assert "  Protected " not in printed and "already protected" not in printed, printed
    assert "attached (openclaw): 0" in status and "NOT protected" in status and str(folder) in status
    assert [row["target"] for row in answer["unprotected"] if row["kind"] == "openclaw"] == [str(folder)]
    assert any("OpenClaw" in error for error in answer["errors"]), answer["errors"]


def test_a_load_path_that_has_gone_is_said_and_the_sweep_still_repairs_it(workspace, tmp_path, capsys):
    """The checkout the config points at was moved or removed. The automatic refresh must still see the agent as
    switched on: that is what writes the right path again."""
    gone = tmp_path / "agent-blackbox" / "integrations" / "openclaw"
    shutil.copytree(BRIDGE, gone, ignore=shutil.ignore_patterns("node_modules", "src", "test"))
    config = {"plugins": {"load": {"paths": [str(gone)]}, "entries": {"blackbox": {"enabled": True}}}}
    (workspace / "openclaw.json").write_text(json.dumps(config), encoding="utf-8")
    assert "attached (openclaw): 1" in _status(capsys) and _unprotected() == []

    shutil.rmtree(gone)

    status = _status(capsys)
    assert "attached (openclaw): 0" in status and "NOT protected" in status
    assert _unprotected() == [str(workspace)]
    target = ("openclaw", workspace)
    assert attach.automatic_targets([target], (), reconcile=True, auto_attach=False) == {target}
    assert attach.attach_openclaw(workspace)["protected"]
    assert "attached (openclaw): 1" in _status(capsys) and _unprotected() == []


def test_a_plugin_openclaw_installed_itself_counts_as_loaded(workspace, capsys):
    """``openclaw plugins install`` keeps its own copy under ``extensions/`` and writes no load path."""
    shutil.copytree(BRIDGE, workspace / "extensions" / "blackbox", ignore=shutil.ignore_patterns("node_modules", "src", "test"))
    (workspace / "openclaw.json").write_text('{"plugins": {"entries": {"blackbox": {"enabled": true}}}}', encoding="utf-8")
    assert "attached (openclaw): 1" in _status(capsys) and _unprotected() == []
