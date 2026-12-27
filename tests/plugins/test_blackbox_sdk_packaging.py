"""The SDK installs like any library: ``pip install <folder>`` and ``npm install <folder>`` work with no
PYTHONPATH and no tsx (the docs review's DX finding 2; the founder's SDK gap list item 4).

Contracts:
- the Python package's version (setup.cfg) is ``blackbox.__version__``; the TypeScript package's
  (package.json) is its ``VERSION``; the SDK changelog's newest entry is that version;
- the committed TypeScript build (``dist/``: JavaScript and type declarations) is exactly what the sources
  build to — a drift test, like the OpenClaw bridge's bundle;
- a wheel built from ``sdk/python`` installs into a fresh environment and, run isolated (``python -I``, no
  PYTHONPATH), connects to a running engine and gets a verdict; it carries ``py.typed`` (PEP 561), so type
  checkers read the client's annotations;
- the same package comes out of a setuptools older than 61, the one macOS's own ``pip3`` builds with: it reads no
  ``[project]`` in pyproject.toml, and installed an empty ``UNKNOWN-0.0.0`` that said success (BB-426);
- ``npm install`` of ``sdk/typescript`` into a fresh project gives a package plain ``node`` imports (no tsx),
  and it too connects and gets a verdict; its ``/testing`` entry gives the TypeScript FakeEngine;
- both packages stay unpublishable ("Private :: Do Not Upload"; ``"private": true``): publishing is the
  founder's call.
"""

from __future__ import annotations

import configparser
import filecmp
import json
import os
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
PY_SDK, TS_SDK = SDK / "python", SDK / "typescript"
TSC = REPO / "node_modules" / ".bin" / "tsc"
UV, NPM, NODE = shutil.which("uv"), shutil.which("npm"), shutil.which("node")
RUN_SECONDS = 120
if str(PY_SDK) not in sys.path:
    sys.path.insert(0, str(PY_SDK))

import blackbox
from blackbox import models
from blackbox.testing import FakeEngine


def _clean_env(tmp_path: Path, **extra: str) -> dict:
    keep = {name: os.environ[name] for name in ("PATH", "LANG", "TMPDIR") if name in os.environ}
    return {**keep, "HOME": str(tmp_path / "home"), "UV_CACHE_DIR": str(tmp_path / "uv-cache"),
            "npm_config_cache": str(tmp_path / "npm-cache"), "npm_config_userconfig": str(tmp_path / "npmrc"),
            **extra}


def test_the_python_package_version_is_the_clients():
    package = configparser.ConfigParser()
    package.read(PY_SDK / "setup.cfg", encoding="utf-8")
    assert package["metadata"]["version"] == blackbox.__version__
    assert "Private :: Do Not Upload" in package["metadata"]["classifiers"].splitlines()
    assert "install_requires" not in package["options"]
    assert set(tomllib.loads((PY_SDK / "pyproject.toml").read_text(encoding="utf-8"))) == {"build-system"}, "one place: setup.cfg"


def test_the_changelogs_newest_entry_is_the_packages_version():
    """The SDK's changelog (DEC-PENDING-132f15) names every release; its newest heading is the version both
    packages carry, so a version bump without its changelog entry fails here."""
    import re
    newest = re.search(r"^## (\S+)", (SDK / "CHANGELOG.md").read_text(encoding="utf-8"), re.MULTILINE).group(1)
    package = json.loads((TS_SDK / "package.json").read_text(encoding="utf-8"))
    assert newest == blackbox.__version__ == package["version"]


def test_the_public_package_files_name_no_internal_record():
    """The open-source review: the changelog and the package files are read by people outside the team; internal record
    numbers (decisions, lessons, fixes, issues) stay out of them."""
    import re
    for path in (SDK / "CHANGELOG.md", PY_SDK / "pyproject.toml", PY_SDK / "setup.cfg", TS_SDK / "package.json"):
        assert not re.search(r"\b(DEC|LES|FIX|BB|KI)-[A-Z0-9-]*\d", path.read_text(encoding="utf-8")), path.name


def test_the_public_contract_attributes_nothing_to_a_person():
    """The spec and the generated client models are read by people outside the team, and the generator copies the
    engine's doc comments into them: no doc there credits a person for a review or a finding ("<Name>'s review",
    "<Name>'s R5"); a doc names the review it comes from (the security review, the privacy review)."""
    import re
    credited = re.compile(r"\b[A-Z][a-z]+'s (review|owner review|nit|rule|connection rule|live proof|words|[A-Z]{1,2}\d)")
    generated = [SDK / "openapi.json", PY_SDK / "blackbox" / "models.py", TS_SDK / "src" / "generated" / "models.ts",
                 *sorted((PY_SDK / "blackbox" / "_models").rglob("*.py"))]
    for path in generated:
        found = credited.search(path.read_text(encoding="utf-8"))
        assert found is None, f"{path.name}: {found.group(0)!r}"



def test_the_shipped_packages_cite_no_internal_record_number():
    """The reviewer's Low: both packages ship their docstrings and comments (the Python package, the TypeScript
    sources and the built dist), read by people outside the team. A reason is said in words, never as an internal
    record number (a decision, a lesson, a fix, an issue) a reader can not open."""
    import re
    internal = re.compile(r"\b(DEC|LES|FIX|BB|KI)-[A-Z0-9-]*\d")
    shipped = [*sorted((PY_SDK / "blackbox").rglob("*.py")), *sorted((TS_SDK / "src").rglob("*.ts")),
               *sorted((TS_SDK / "dist").rglob("*.*s"))]
    found = [(path.name, match.group(0)) for path in shipped
             for match in internal.finditer(path.read_text(encoding="utf-8"))]
    assert shipped and found == [], found


def test_the_public_spec_carries_no_internal_record_number_or_design_section():
    """The spec is published: its descriptions say a reason in words, never an internal record number (a decision, a
    lesson, a fix, an issue) or a section of the internal design, which a reader outside the team can not open."""
    import re
    internal = re.compile(r"\b(DEC|LES|FIX|BB|KI)-[A-Z0-9-]*\d|§\s?\d|\bdesign §")
    for path in (SDK / "openapi.json", PY_SDK / "blackbox" / "models.py", TS_SDK / "src" / "generated" / "models.ts",
                 *sorted((PY_SDK / "blackbox" / "_models").rglob("*.py"))):
        found = internal.search(path.read_text(encoding="utf-8"))
        assert found is None, f"{path.name}: {found.group(0)!r}"


def test_the_typescript_package_version_is_the_clients():
    package = json.loads((TS_SDK / "package.json").read_text(encoding="utf-8"))
    index = (TS_SDK / "dist" / "version.js").read_text(encoding="utf-8")
    assert f'export const VERSION = "{package["version"]}";' in index
    assert package["private"] is True and package["files"] == ["dist"] and not package.get("dependencies")


@pytest.mark.skipif(not TSC.exists(), reason="typescript not installed")
def test_the_committed_typescript_build_is_what_the_sources_build_to(tmp_path):
    out = tmp_path / "dist"
    subprocess.run([str(TSC), "-p", str(TS_SDK / "tsconfig.build.json"), "--outDir", str(out)], check=True,
                   capture_output=True, text=True, timeout=RUN_SECONDS)
    def files(root):   # every file of the build, by its path under dist/ (dist/platform/ too)
        return sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())
    committed = files(TS_SDK / "dist")
    assert files(out) == committed, "run: npm run build (in sdk/typescript)"
    _same, mismatch, errors_ = filecmp.cmpfiles(out, TS_SDK / "dist", committed, shallow=False)
    assert not mismatch and not errors_, f"stale dist/ files {mismatch + errors_}: run npm run build"


@pytest.mark.skipif(UV is None, reason="uv not installed")
def test_the_python_package_installs_and_works_without_pythonpath(tmp_path):
    source = tmp_path / "source"
    shutil.copytree(PY_SDK, source, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build"))
    wheel = subprocess.run([sys.executable, "-c", "import setuptools.build_meta as b; print(b.build_wheel('wheels'))"],
                           cwd=source, check=True, capture_output=True, text=True, timeout=RUN_SECONDS).stdout.split()[-1]
    env = _clean_env(tmp_path)
    venv = tmp_path / "venv"
    subprocess.run([UV, "venv", "--offline", "--python", sys.executable, str(venv)], env=env, check=True,
                   capture_output=True, text=True, timeout=RUN_SECONDS)
    subprocess.run([UV, "pip", "install", "--offline", "--no-deps", "--python", str(venv / "bin" / "python"),
                    str(source / "wheels" / wheel)], env=env, check=True, capture_output=True, text=True,
                   timeout=RUN_SECONDS)
    with FakeEngine() as fake:
        fake.script_check(models.Verdict(decision="block", reason="verified threat"))
        script = ("import blackbox, blackbox.testing; bb = blackbox.connect(); "
                  "print(blackbox.__version__, bb.scope, bb.check('bash', {'command': 'ls'}).decision)")
        result = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", script], cwd=tmp_path,
                                env={**env, "BLACKBOX_HOME": str(fake.home)}, capture_output=True, text=True,
                                timeout=RUN_SECONDS, check=False)
    assert result.stdout.split() == [blackbox.__version__, "owner", "block"], result.stdout + result.stderr


def test_the_python_wheel_says_its_package_is_typed(tmp_path):
    """Without the marker mypy and pyright treat every call into the client as untyped (the code-quality review)."""
    source = tmp_path / "source"
    shutil.copytree(PY_SDK, source, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build"))
    wheel = subprocess.run([sys.executable, "-c", "import setuptools.build_meta as b; print(b.build_wheel('wheels'))"],
                           cwd=source, check=True, capture_output=True, text=True, timeout=RUN_SECONDS).stdout.split()[-1]
    assert "blackbox/py.typed" in zipfile.ZipFile(source / "wheels" / wheel).namelist()


#: Builds the wheel as a setuptools older than 61 does: what pyproject.toml says of the package is not read.
_OLD_SETUPTOOLS = """
import setuptools.build_meta as build
from setuptools.config import pyprojecttoml
pyprojecttoml.apply_configuration = lambda dist, *args, **kwargs: dist
build.build_wheel("wheels")
"""
#: macOS's own Python, there once Apple's developer tools are.
APPLES_PYTHON = "/usr/bin/python3"


def _wheel_built_by(source: Path, script: str) -> zipfile.ZipFile:
    shutil.copytree(PY_SDK, source, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build"))
    subprocess.run([sys.executable, "-c", script], cwd=source, check=True, capture_output=True, text=True, timeout=RUN_SECONDS)
    [wheel] = (source / "wheels").iterdir()
    return zipfile.ZipFile(wheel)


def test_an_old_setuptools_builds_the_same_package(tmp_path):
    old = _wheel_built_by(tmp_path / "old", _OLD_SETUPTOOLS)
    new = _wheel_built_by(tmp_path / "new", "import setuptools.build_meta as build; build.build_wheel('wheels')")
    assert Path(old.filename).name == Path(new.filename).name == f"agent_blackbox-{blackbox.__version__}-py3-none-any.whl"
    assert sorted(old.namelist()) == sorted(new.namelist())
    on_disk = {path.relative_to(PY_SDK).as_posix() for path in (PY_SDK / "blackbox").rglob("*.py*") if path.suffix != ".pyc"}
    assert on_disk <= set(old.namelist()), "a package missing from setup.cfg's list"


def _apples_python_is_here() -> bool:
    """WHY xcode-select first: without the developer tools, starting ``/usr/bin/python3`` opens Apple's install dialog."""
    return sys.platform == "darwin" and subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True, timeout=30,
                                                       check=False).returncode == 0 and os.access(APPLES_PYTHON, os.X_OK)


@pytest.mark.skipif(not _apples_python_is_here(), reason="macOS's own Python needs a Mac with Apple's developer tools")
def test_macoss_own_pip_installs_the_client(tmp_path):
    """The real case, offline: ``--no-build-isolation`` builds with the setuptools Apple ships, as its pip does anyway."""
    source, site = tmp_path / "source", tmp_path / "site"
    shutil.copytree(PY_SDK, source, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build"))
    env = {**_clean_env(tmp_path), "PATH": "/usr/bin:/bin", "PIP_CONFIG_FILE": os.devnull, "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    done = subprocess.run([APPLES_PYTHON, "-m", "pip", "install", "--no-index", "--no-build-isolation", "--target", str(site),
                           str(source)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=RUN_SECONDS, check=False)
    assert f"Successfully installed agent-blackbox-{blackbox.__version__}" in done.stdout, done.stdout + done.stderr
    ran = subprocess.run([APPLES_PYTHON, "-c", "import blackbox; print(blackbox.__version__)"], cwd=tmp_path,
                         env={**env, "PYTHONPATH": str(site)}, capture_output=True, text=True, timeout=RUN_SECONDS, check=False)
    assert ran.stdout.strip() == blackbox.__version__, ran.stderr


@pytest.mark.skipif(NPM is None or NODE is None, reason="npm/node not installed")
def test_the_typescript_package_installs_and_runs_on_plain_node(tmp_path):
    project = tmp_path / "app"
    project.mkdir()
    (project / "package.json").write_text(json.dumps({"name": "app", "private": True, "type": "module"}),
                                          encoding="utf-8")
    env = _clean_env(tmp_path)
    subprocess.run([NPM, "install", "--offline", "--no-audit", "--no-fund", "--ignore-scripts", str(TS_SDK)],
                   cwd=project, env=env, check=True, capture_output=True, text=True, timeout=RUN_SECONDS)
    with FakeEngine() as fake:
        fake.script_check(models.Verdict(decision="block", reason="verified threat"))
        script = ("import { connect, VERSION } from '@umanitek/blackbox';"
                  "import { FakeEngine } from '@umanitek/blackbox/testing';"
                  "const bb = await connect(); const v = await bb.check('bash', { command: 'ls' });"
                  "const own = await FakeEngine.start(); const mine = await (await own.connect()).check('bash');"
                  "await own.close(); console.log(VERSION, bb.scope, v.decision, mine.decision);")
        result = subprocess.run([NODE, "--input-type=module", "-e", script], cwd=project,
                                env={**env, "BLACKBOX_HOME": str(fake.home)}, capture_output=True, text=True,
                                timeout=RUN_SECONDS, check=False)
    version = json.loads((TS_SDK / "package.json").read_text(encoding="utf-8"))["version"]
    assert result.stdout.split() == [version, "owner", "block", "allow"], result.stdout + result.stderr


def _relative_imports(module: Path) -> list[str]:
    import re
    text = module.read_text(encoding="utf-8")
    return re.findall(r"""(?:^|\n)\s*(?:import|export)\b[^'"]*?from\s+["']([^"']+)["']""", text) + \
        re.findall(r"""(?:^|\n)\s*import\s+["']([^"']+)["']""", text)


def test_the_core_entry_never_reaches_node():
    """A browser view imports ``@umanitek/blackbox/core`` (records, errors, Change, HELD, Answer, Requester,
    namespaces) and must never pull ``node:http`` or any other Node module, however deep (the packaging gap)."""
    package = json.loads((TS_SDK / "package.json").read_text(encoding="utf-8"))
    entry = package["exports"]["./core"]
    seen, todo, node_modules_used = set(), [TS_SDK / entry["import"]], []
    while todo:
        module = todo.pop().resolve()
        if module in seen:
            continue
        seen.add(module)
        for target in _relative_imports(module):
            if target.startswith("node:") or not target.startswith("."):
                node_modules_used.append(f"{module.name} -> {target}")
            else:
                todo.append(module.parent / target)
    assert not node_modules_used, node_modules_used
    assert (TS_SDK / entry["types"]).exists()
