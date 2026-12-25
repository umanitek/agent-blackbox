"""No code in an installed copy imports a module that copy leaves out (BB-LINUX-130).

An install keeps only its own OS's ``platform`` entries (``kernel.os_layout``). A module that imports another OS's file
without a platform check fails on every install of the other OSes. The repository holds every OS's file, so only a
check on the copy itself sees it (the SDK's listener imported Linux's and macOS's modules at load, and every command
through ``kernel.bundled_sdk`` crashed on a fresh Linux install, on macOS the same).

What it checks, for Linux, macOS and Windows, on a copy built as an install builds it
(``tests/plugins/_blackbox_install_layout``):

- Python: every ``from … import …`` and ``import plugins.blackbox.…`` in a kept file, module level or inside a
  function (a lazy import fails too, when called), whose module or imported submodule is in the repository but not in
  the copy. Such an import passes only behind an ``if`` whose test names the platform (as the facades'
  ``if sys.platform == "darwin":``) or inside a ``try``.
- TypeScript and JavaScript: every static ``import … from "./…"``, ``export … from "./…"`` or bare ``import "./…"`` in
  a kept ``.ts``, ``.mts`` or ``.js`` file (not ``.d.ts``: types only) whose target the copy leaves out.

Out of its scope, and why: a module named at run time (``importlib.import_module(f"…{name}")``, a dynamic
``import("./…")``) loads only when called. That is how an OS's own code is loaded (the SDK's ``platform.for_platform``
and ``loadPlatformCode``), so only the callers' OS checks guard it.

Which files an install leaves out has two writers: the copy (``os_layout.other_os_entries``: ``blackbox attach`` and the
installer's refresh) and the install's sparse checkout (``os_layout.other_os_patterns``, read by git). The last test
holds git's reading of the patterns to the copy's, so this guard covers both layouts.
"""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from plugins.blackbox.kernel import os_layout
from tests.plugins._blackbox_install_layout import SYSTEMS, install_copy

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_ROOT = "plugins/blackbox"
PLUGIN = REPO_ROOT / PLUGIN_ROOT
#: Folders neither a copy nor the checks below look in (build output and caches; ``tests`` is left out by the copy).
NOT_SHIPPED = {"node_modules", "target", "__pycache__", "tests"}
SCRIPT_SUFFIXES = (".ts", ".mts", ".js")
#: A static import or re-export of a relative path, or a bare relative import (``import "./x.js"``).
_STATIC_IMPORT = re.compile(r"""^\s*(?:import|export)\s(?!type\s)(?:[^;'"]*?\sfrom\s+)?["'](\.{1,2}/[^"']+)["']""",
                            re.MULTILINE)


def _files(root: Path, suffixes: tuple[str, ...]) -> set[PurePosixPath]:
    """Every file under *root* ending in one of *suffixes*, relative to *root*, outside :data:`NOT_SHIPPED` folders."""
    return {PurePosixPath(p.relative_to(root).as_posix()) for p in root.rglob("*")
            if p.is_file() and p.name.endswith(suffixes) and not NOT_SHIPPED & set(p.relative_to(root).parts)}


def _module_in(parts: list[str], files: set[PurePosixPath]) -> bool:
    """Whether the module *parts* (relative to the plugin; [] is the plugin itself) is a file of *files*."""
    if not parts:
        return PurePosixPath("__init__.py") in files
    path = PurePosixPath(*parts)
    return path.with_suffix(".py") in files or path / "__init__.py" in files


def _imported_modules(node: ast.AST, rel: PurePosixPath) -> list[list[str]]:
    """The plugin modules *node* (an import in the file *rel*) names: its module and each name that may be a submodule."""
    if isinstance(node, ast.Import):
        return [name.name.split(".")[2:] for name in node.names if name.name.startswith(PLUGIN_ROOT.replace("/", ".") + ".")]
    if not isinstance(node, ast.ImportFrom):
        return []
    if node.level:
        package = list(rel.parent.parts)
        module = package[: len(package) - (node.level - 1)] + (node.module.split(".") if node.module else [])
    elif node.module and node.module.startswith(PLUGIN_ROOT.replace("/", ".") + "."):
        module = node.module.split(".")[2:]
    else:
        return []
    return [module] + [module + [name.name] for name in node.names]


def _guarded(ancestors: list[ast.AST]) -> bool:
    return any(isinstance(a, ast.Try) or (isinstance(a, ast.If) and "platform" in ast.unparse(a.test)) for a in ancestors)


def _python_hits(copy: Path) -> list[str]:
    everywhere, kept = _files(PLUGIN, (".py",)), _files(copy, (".py",))
    hits = []
    for rel in sorted(kept):
        tree = ast.parse((copy / rel).read_text(encoding="utf-8"))
        parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            missing = [m for m in _imported_modules(node, rel) if _module_in(m, everywhere) and not _module_in(m, kept)]
            if not missing:
                continue
            ancestors, at = [], node
            while at in parent:
                at = parent[at]
                ancestors.append(at)
            if not _guarded(ancestors):
                hits += [f"{rel}:{node.lineno} imports {'.'.join(m)}" for m in missing]
    return hits


def _script_hits(copy: Path) -> list[str]:
    everywhere, kept = _files(PLUGIN, SCRIPT_SUFFIXES), _files(copy, SCRIPT_SUFFIXES)
    hits = []
    for rel in sorted(p for p in kept if not p.name.endswith(".d.ts")):
        for found in _STATIC_IMPORT.finditer((copy / rel).read_text(encoding="utf-8")):
            target = PurePosixPath(*_normal(rel.parent / found.group(1)))
            if target in everywhere and target not in kept:
                line = found.string.count("\n", 0, found.start(1)) + 1
                hits.append(f"{rel}:{line} imports {target}")
    return hits


def _normal(path: PurePosixPath) -> list[str]:
    parts: list[str] = []
    for part in path.parts:
        if part == "..":
            parts.pop()
        elif part != ".":
            parts.append(part)
    return parts


@pytest.fixture(scope="module", params=SYSTEMS)
def installed(request, tmp_path_factory) -> tuple[str, Path]:
    """(``sys.platform``, the plugin copied as an install on that OS copies it)."""
    copy = tmp_path_factory.mktemp(request.param) / "blackbox"
    install_copy(PLUGIN, copy, request.param)
    return request.param, copy


def test_no_python_in_an_installed_copy_imports_a_module_the_copy_leaves_out(installed):
    system, copy = installed
    assert _python_hits(copy) == [], f"on {system}, unguarded imports of another OS's module"


def test_no_script_in_an_installed_copy_statically_imports_a_file_the_copy_leaves_out(installed):
    system, copy = installed
    assert _script_hits(copy) == [], f"on {system}, static imports of another OS's file"


@pytest.mark.parametrize("system", SYSTEMS)
def test_the_sparse_checkout_leaves_out_exactly_the_files_the_copy_leaves_out(tmp_path, system):
    """git reads ``other_os_patterns`` (the install's checkout) as the copy reads ``other_os_entries``: same files out."""
    ignore = tmp_path / "other-os"
    # A sparse-checkout "!" line leaves a path out; as a gitignore line without the "!" it matches the same paths.
    ignore.write_text("\n".join(line[1:] for line in os_layout.other_os_patterns(PLUGIN_ROOT, system)) + "\n",
                      encoding="utf-8")
    listed = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "--cached", "--ignored", f"--exclude-from={ignore}",
                             "--", PLUGIN_ROOT], check=True, capture_output=True, text=True, timeout=60).stdout
    by_git = {PurePosixPath(line).relative_to(PLUGIN_ROOT) for line in listed.splitlines()}
    copy = tmp_path / "blackbox"
    install_copy(PLUGIN, copy, system)
    tracked = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "--", PLUGIN_ROOT], check=True,
                             capture_output=True, text=True, timeout=60).stdout.splitlines()
    by_copy = {rel for rel in (PurePosixPath(line).relative_to(PLUGIN_ROOT) for line in tracked)
               if not NOT_SHIPPED & set(rel.parts) and not (copy / rel).exists()}
    assert by_git - {rel for rel in by_git if NOT_SHIPPED & set(rel.parts)} == by_copy
    assert by_copy, "another OS's files exist to leave out"
