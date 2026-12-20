"""Every name a plugin module reads resolves (LES-266, 2026-12-14).

WHY: Blackbox's detectors run fail-open (``detection.run_isolated``), so a NameError inside one is swallowed and
its protection silently disappears. A rebase onto land merged a rule cleanly beside a refactor that had moved the
helper it called (``keychain._program_runs`` -> ``command_line.program_runs``): every keychain finding vanished
(109 failures, seen only in a related run), and ``scripts/check`` blocks only a few ruff codes. The CLAUDE.md
invariant "every relative import must resolve, including lazy ones" covered imports, not names.

The check is the standard library's own scope analysis (``symtable``: the compiler's symbol tables), so it needs
no linter in any test environment: a name read in any scope that is neither local there, nor bound at module
level (an import, a def, an assignment, a ``global`` assigned in a function), nor a builtin or an implicit module
name, is reported. A module with a star import is skipped (its names are not knowable statically).
"""

from __future__ import annotations

import ast
import builtins
import symtable
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[2] / "plugins" / "blackbox"
#: Names every module has without binding them (the interpreter's, including 3.14's lazy annotations).
IMPLICIT = frozenset({"__file__", "__name__", "__doc__", "__spec__", "__loader__", "__package__", "__path__", "__builtins__",
                      "__dict__", "__annotations__", "__all__", "__debug__", "__conditional_annotations__", "__annotate__",
                      "__qualname__", "__module__", "__class__", "__classdictcell__", "__firstlineno__", "__static_attributes__"})


def undefined_names(source: str, name: str) -> list[str]:
    """``<scope>: <name>`` for each name *source* reads that nothing binds."""
    tree = ast.parse(source)
    if any(isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names) for node in ast.walk(tree)):
        return []
    top = symtable.symtable(source, name, "exec")
    bound = {each.get_name() for each in top.get_symbols() if each.is_imported() or each.is_assigned() or each.is_namespace()}

    def globals_assigned(table: symtable.SymbolTable) -> None:
        for child in table.get_children():
            bound.update(each.get_name() for each in child.get_symbols() if each.is_declared_global() and each.is_assigned())
            globals_assigned(child)

    globals_assigned(top)
    known = set(dir(builtins)) | IMPLICIT | bound
    missing: list[str] = []

    def check(table: symtable.SymbolTable) -> None:
        for each in table.get_symbols():
            reads_outside = each.is_referenced() and (each.is_global() if table is not top else not (each.is_assigned() or each.is_imported()))
            if reads_outside and not each.is_local() and each.get_name() not in known:
                missing.append(f"{table.get_name()}: {each.get_name()}")
        for child in table.get_children():
            check(child)

    check(top)
    return missing


def test_no_plugin_module_reads_a_name_nothing_binds():
    found = [f"{path.relative_to(PLUGIN)}: {each}" for path in sorted(PLUGIN.rglob("*.py")) if "__pycache__" not in path.parts
             for each in undefined_names(path.read_text(encoding="utf-8"), str(path))]
    assert not found, "names nothing binds (a fail-open detector would hide the NameError):\n" + "\n".join(found)


def test_the_check_finds_a_moved_helper_called_by_its_old_name():
    """The case that hid 109 failures: a helper moved to another module, still called by its old name."""
    moved = ("from ..command_line.program_runs import program_runs\n\n"
             "def _prints_dev_token(command):\n    for word, arguments, _ in _program_runs(command):\n        return word\n")
    assert undefined_names(moved, "keychain.py") == ["_prints_dev_token: _program_runs"]


def test_the_check_knows_locals_globals_and_class_scopes():   # control: no false finding on ordinary code
    ordinary = ("import os\nCOUNT = 0\n\ndef bump(items):\n    global COUNT\n    COUNT += len([x for x in items if x])\n"
                "    return os.sep\n\nclass Shape:\n    size = 1\n    def area(self):\n        return self.size * COUNT\n"
                "\ndef later():\n    global MADE\n    MADE = 1\n\ndef uses():\n    return MADE\n")
    assert undefined_names(ordinary, "ordinary.py") == []
