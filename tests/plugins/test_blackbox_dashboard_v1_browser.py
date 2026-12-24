"""The dashboard page speaks v1 itself (engine SDK M2; ``v1_routes/browser_files.py``, ``static/v1_client.js``).

Contracts:
- the engine serves exactly the import closure of the TypeScript client's ``dist/core.js`` at ``/sdk/core/<file>``
  (a rebuilt client that needs another file fails here, never silently in a browser), by name only: an unknown name
  or a path is 404;
- ``/v1-client.js`` is served, and every name it imports from ``/sdk/core/core.js`` is exported by the built core.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

browser_files = load_blackbox("dashboard.v1_routes.browser_files")
IMPORT = re.compile(r"""from\s+["'](\.\.?/[A-Za-z0-9_/.-]+\.js)["']""")


def _closure(first: str) -> set[str]:
    seen, todo = set(), [first]
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            text = (browser_files.DIST / name).read_text(encoding="utf-8")
            folder = posixpath.dirname(name)
            todo += [posixpath.normpath(posixpath.join(folder, found)) for found in IMPORT.findall(text)]
    return seen


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def test_the_served_files_are_exactly_the_core_entrys_import_closure():
    assert set(browser_files.CORE_FILES) == _closure("core.js")


def test_each_core_file_is_served_by_name_only(v1):
    for name in browser_files.CORE_FILES:
        answer = v1.client.get(f"/sdk/core/{name}")
        assert answer.status_code == 200 and answer.headers["content-type"].startswith("application/javascript"), name
    for name in ("client.js", "transport.js", "proof.js", "..%2Fpackage.json", "index.js", "generated/../client.js",
                 "decode.js", "models.js"):
        assert v1.client.get(f"/sdk/core/{name}").status_code == 404, name


def test_the_page_module_is_served_and_imports_only_what_core_exports(v1):
    assert v1.client.get("/v1-client.js").status_code == 200
    module = browser_files.PAGE_MODULE.read_text(encoding="utf-8")
    imported = re.search(r"import\s*\{([^}]*)\}\s*from\s*\"/sdk/core/core\.js\"", module, re.DOTALL).group(1)
    names = {name.strip() for name in imported.split(",") if name.strip()}
    exported = Path(browser_files.DIST / "core.d.ts").read_text(encoding="utf-8") + "".join(
        (browser_files.DIST / f"{stem}.d.ts").read_text(encoding="utf-8") for stem in ("errors", "namespaces", "wire"))
    missing = [name for name in names if not re.search(rf"\b(class|function|const)\s+{name}\b", exported)]
    assert names and not missing, missing
