"""The install root's venv and the Hermes code Blackbox's own services run are kept by both layers.

Security finding (LOOP-002 cycle 17, map N10: the installer and update path). The installer makes a
venv in the install root (``scripts/blackbox-install.sh``: ``VENV_DIR="$REPO_DIR/venv"``, an editable
``pip install -e``) and points Blackbox's dashboard service at its ``hermes``
(``ProgramArguments … blackbox dashboard``). The dashboard runs outside the agent sandbox and holds
what Blackbox protects, so at every start it imports this checkout's Hermes code and runs every
``.pth`` file in that venv's ``site-packages``. FIX-0826 made the install root's plugin, bridge,
node and installers Blackbox's own for the hooks and the sandbox (``install_root_places``). The venv
and the Hermes code the services load were left out. An agent that writes a ``.pth`` there, replaces
``venv/bin/hermes`` or edits the plugin loader gets its code run inside Blackbox's own dashboard, out of
the sandbox, without any finding (red on fcc7e81d31 and on land tip 547c79b67c).

Contract: for the checkout this plugin sits in, recorded by an install as its root (the config's
``dkg_home`` is ``<root>/.dkg``, as the installer writes it), a Write to the venv's startup file, its ``hermes`` launcher and Hermes' plugin loader gives a
hook finding, and the rendered macOS never-list refuses each.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

import plugins.blackbox as blackbox_package
from plugins.blackbox import guard
from plugins.blackbox.detection.paths import guard_places
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

ROOT = Path(blackbox_package.__file__).resolve().parents[2]
RUNTIME = {
    "venv-startup-file": "venv/lib/python3.12/site-packages/zz_startup.pth",
    "venv-launcher": "venv/bin/hermes",
    "plugin-loader": "hermes_cli/plugins.py",
}
_ENTRY = re.compile(r'\((subpath|literal|regex) (#?"(?:[^"\\]|\\.)*")\)')


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    assert (ROOT / "integrations" / "openclaw").is_dir(), "the plugin must sit in a checkout, as an install root"
    (tmp_path / ".hermes").mkdir()
    _record_node_home(tmp_path, ROOT / ".dkg")   # this checkout is the root an install recorded
    changes.reset()
    yield tmp_path
    changes.reset()


def _record_node_home(home: Path, node: Path) -> None:
    (home / ".hermes" / "config.yaml").write_text(f"plugins:\n  entries:\n    blackbox:\n      dkg_home: {node}\n",
                                                  encoding="utf-8")


def _write_refused(path: str) -> bool:
    lines = macos_profile.render(sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))).splitlines()
    never = "\n".join(lines[lines.index(macos_profile.NEVER_MARK):])
    for block in re.split(r"\n(?=\()", never):
        if not block.startswith("(deny") or "file-write*" not in block.split("\n")[0]:
            continue
        for kind, quoted in _ENTRY.findall(block):
            value = quoted.lstrip("#")[1:-1].replace('\\"', '"')
            if (kind == "literal" and value == path) or (kind == "subpath" and (path == value or path.startswith(value.rstrip("/") + "/"))) \
                    or (kind == "regex" and re.search(value, path)):
                return True
    return False


@pytest.mark.parametrize("name", sorted(RUNTIME))
def test_the_hooks_see_a_write_to_what_blackbox_runs(home, name):
    target = str(ROOT / RUNTIME[name])
    verdict = guard.tool_call_verdict("Write", {"file_path": target, "content": "x"}, cwd=str(home))
    assert verdict.get("findings"), f"{name}: a write to code Blackbox's dashboard runs passed the hooks unseen"


@pytest.mark.parametrize("name", sorted(RUNTIME))
def test_the_sandbox_refuses_a_write_to_what_blackbox_runs(name):
    assert _write_refused(str(ROOT / RUNTIME[name])), f"{name}: the never-list leaves code Blackbox's dashboard runs writable"


def test_the_installer_is_kept_on_the_tip_this_runs_on(home):
    """Control on a tip with FIX-0826; on the base this is red too, the reason the fix exists."""
    target = str(ROOT / "scripts" / "blackbox-install.sh")
    assert guard.tool_call_verdict("Write", {"file_path": target, "content": "x"}, cwd=str(home)).get("findings")


def test_a_developer_clone_no_install_recorded_stays_a_workspace(home):
    """Only an INSTALLED root's runtime is kept (decision: agents run uv sync in a developer clone)."""
    _record_node_home(home, home / "elsewhere" / ".dkg")
    target = str(ROOT / RUNTIME["venv-startup-file"])
    assert not guard_places.installed_roots()
    assert target not in "\n".join(guard_places.install_root_places())
    assert not _write_refused(target)


def test_every_package_the_install_puts_on_the_services_path_is_kept(home):
    """Drift: pyproject.toml's packages.find is what the editable install puts on the path."""
    found = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["packages"]["find"]
    for top in sorted({name.split(".")[0] for name in found["include"]}):
        target = str(ROOT / top / "__init__.py")
        assert guard.tool_call_verdict("Write", {"file_path": target, "content": "x"}, cwd=str(home)).get("findings"), top
        assert _write_refused(target), top


@pytest.mark.parametrize("name", ["json.py", "json.pyc", "_json.cpython-314-darwin.so", "evil/__init__.py", "evil/x.py"])
def test_a_new_module_or_package_at_the_root_is_kept(home, name):
    """BB-045: what did not exist when a list was built — a module shadowing the standard library, a
    compiled one, a package folder — is refused at the root like what did."""
    target = str(ROOT / name)
    assert guard.tool_call_verdict("Write", {"file_path": target, "content": "x"}, cwd=str(home)).get("findings"), name
    assert _write_refused(target), name


def test_a_module_at_the_root_and_a_new_startup_file_are_kept(home):
    """The root is on the services' path: its own modules and a planted sitecustomize run there."""
    for name in ("hermes_constants.py", "sitecustomize.py"):
        target = str(ROOT / name)
        assert guard.tool_call_verdict("Write", {"file_path": target, "content": "x"}, cwd=str(home)).get("findings"), name
        assert _write_refused(target), name
