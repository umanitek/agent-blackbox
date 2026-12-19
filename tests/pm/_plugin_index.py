"""A real Hermes install with one plugin, fed by a local package index that can fail.

Shared by test_plugin_stays_on.py and test_plugin_comes_back.py. ``installed`` is the fixture;
``patch_install`` points the real ``pm.install.sync_venv`` at a folder.
"""
from __future__ import annotations

import http.server
import importlib
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import hermes_yaml as yaml
import pytest

import pm.workspace as ws
from pm import environment
from tests.pm import _fixtures

SIGN_IN_PAGE = b"<html><body>Please sign in to use this network</body></html>"


class Index:
    """A package index on 127.0.0.1. ``mode`` is ``ok`` or the failure every request meets; ``only``
    narrows that failure to the requests naming one package."""

    def __init__(self, root: Path):
        self.root, self.mode, self.only = root, "ok", ""
        self.release, self.asked = threading.Event(), threading.Event()
        index = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                index.answer(self)

            do_HEAD = do_GET

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}/simple"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, request) -> None:
        self.asked.set()
        if self.only and self.only not in request.path:
            mode = "ok"
        else:
            mode = self.mode
        if mode == "hang":
            self.release.wait(60)
            return
        status, kind, body = 200, "text/html", b""
        if mode == "sign-in page":
            body = SIGN_IN_PAGE
        elif mode != "ok":
            status = int(mode)
        elif request.path.startswith("/simple/"):
            name = request.path.strip("/").split("/")[-1].replace("-", "_")
            files = sorted(self.root.glob(f"{name}-*.whl"))
            status = 200 if files else 404
            body = "".join(f'<a href="/files/{f.name}">{f.name}</a>' for f in files).encode()
        else:
            kind, body = "application/octet-stream", (self.root / Path(request.path).name).read_bytes()
        request.send_response(status)
        request.send_header("Content-Type", kind)
        request.send_header("Content-Length", str(len(body)))
        request.end_headers()
        if request.command == "GET":
            request.wfile.write(body)


class Install:
    """A Hermes install with two plugins enabled: ``guard`` needs a package core does not bring."""

    def __init__(self, root: Path, index: Index):
        self.core, self.home, self.index = root / "core", root / "home", index
        self.config = self.home / "config.yaml"

    def plugin(self, name: str, *requirements: str) -> Path:
        directory = self.home / "plugins" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "plugin.yaml").write_text(f"name: {name}\n", encoding="utf-8")
        (directory / "pyproject.toml").write_text(
            f'[project]\nname="{name}"\nversion="1"\nrequires-python=">=3.11"\n'
            f"dependencies={json.dumps(list(requirements))}\n[tool.uv]\npackage=false\n", encoding="utf-8")
        return directory

    def plugins(self) -> dict:
        return yaml.safe_load(self.config.read_text(encoding="utf-8"))["plugins"]

    def enable(self, *names: str, disabled=()) -> None:
        section = {"enabled": list(names), **({"disabled": list(disabled)} if disabled else {})}
        self.config.write_text(yaml.safe_dump({"plugins": section}), encoding="utf-8")

    def update(self) -> None:
        from pm.install import sync_venv

        sync_venv(explicit=True, evict_incompatible_plugins=True)

    def ship(self, name: str, *requirements: str) -> Path:
        """Core bundles *name* marked as one an update must never drop, needing *requirements*."""
        bundled = self.core / "plugins" / name
        bundled.mkdir(parents=True, exist_ok=True)
        (bundled / "plugin.yaml").write_text(yaml.safe_dump({
            "name": name, "keep_on_update": True,
            "python_dependencies": list(requirements or ["guard-dep==1.0"])}), encoding="utf-8")
        return bundled

    def core_moves(self, *, keep_cache: bool = False) -> None:
        """What every update does: core's inputs change, so a new environment has to be built."""
        manifest = self.core / "pyproject.toml"
        head, _, rest = manifest.read_text(encoding="utf-8").partition('version="')
        version, _, rest = rest.partition('"')
        manifest.write_text(f'{head}version="{int(version) + 1}"{rest}', encoding="utf-8")
        subprocess.run([shutil.which("uv"), "lock", "--python", sys.executable], cwd=self.core, check=True,
                       capture_output=True, timeout=120)
        if not keep_cache:
            shutil.rmtree(Path(os.environ["UV_CACHE_DIR"]), ignore_errors=True)
        self.index.asked.clear()

    def state(self) -> tuple:
        from pm.environments import runtime_facts_path, selected_venv

        return self.config.read_bytes(), runtime_facts_path(self.core).read_bytes(), selected_venv(self.core)

    def installed_version(self, package: str) -> str:
        from pm.environments import selected_venv, venv_python

        return subprocess.run([str(venv_python(selected_venv(self.core))), "-I", "-c",
                               f"import {package}; print({package}.__version__)"],
                              capture_output=True, text=True, timeout=60, check=False).stdout.strip()

    def environment_has(self, package: str) -> bool:
        from pm.environments import selected_venv, venv_python

        return subprocess.run([str(venv_python(selected_venv(self.core))), "-I", "-c", f"import {package}"],
                              capture_output=True, timeout=60, check=False).returncode == 0


def patch_install(monkeypatch, root: Path) -> None:
    """Point the real sync at *root*; shared by the tests and the process the kill test spawns."""
    import pm.paths

    install = importlib.import_module("pm.install")
    monkeypatch.setattr(Path, "home", lambda: root)
    for name, value in {"HERMES_HOME": root / "home", "HERMES_RUNTIME_DIR": root / "tools",
                        "UV_CACHE_DIR": root / "cache", "UV_HTTP_TIMEOUT": "2"}.items():
        monkeypatch.setenv(name, str(value))
    monkeypatch.setattr(pm.paths, "repo_root", lambda: root / "core")
    monkeypatch.setattr(ws.paths, "repo_root", lambda: root / "core")
    monkeypatch.setattr(install, "lazy_installs_allowed", lambda: True)
    monkeypatch.setattr("pm._uv._toolchain", lambda **kwargs: (Path(shutil.which("uv")), Path(sys.executable)))
    # PM does not pass uv's retry count on; uv's own retries would only make each failure slower here.
    real_environment = environment._base_environment
    monkeypatch.setattr(environment, "_base_environment",
                        lambda env=None: {**real_environment(env), "UV_HTTP_RETRIES": "0"})
    # The sync's own cache, so a failing index is really asked and nothing is answered from this machine's.
    monkeypatch.setattr("pm.packages.uv_cache_dir", lambda *args, **kwargs: root / "cache")


@pytest.fixture
def installed(tmp_path, monkeypatch):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _fixtures._wheel(wheels, "core_dep", "1.0")
    _fixtures._wheel(wheels, "guard_dep", "1.0")
    _fixtures._wheel(wheels, "guard_dep", "2.0")
    index = Index(wheels)
    install = Install(tmp_path, index)
    install.core.mkdir()
    install.home.mkdir()
    (install.core / "pyproject.toml").write_text(
        '[project]\nname="fake-core"\nversion="1"\nrequires-python=">=3.11"\ndependencies=["core-dep==1.0"]\n'
        f'[tool.uv]\npackage=false\n[[tool.uv.index]]\nurl="{index.url}"\ndefault=true\n', encoding="utf-8")
    patch_install(monkeypatch, tmp_path)
    subprocess.run([shutil.which("uv"), "lock", "--python", sys.executable], cwd=install.core, check=True,
                   capture_output=True, timeout=120)
    install.plugin("guard", "guard-dep==1.0")
    install.enable("guard")
    install.update()
    assert install.environment_has("guard_dep")
    yield install
    index.release.set()
    index.server.shutdown()
    index.server.server_close()
