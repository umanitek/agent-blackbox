"""Every regular expression Blackbox runs on text it judges, found by itself (test support).

:func:`collect` imports the judging packages and returns each pattern with the way the code
applies it, so a pattern added later is measured without anybody listing it:

* compiled objects held by a module (a global, or inside a tuple, dict or record), and what stands
  for one expression without being one (``kernel.linear_search``), and
* the literal (or module-constant) pattern of every ``re.<function>(…)`` call in its source.

Usage::

    patterns, unread = collect()
    patterns[0].where      # "detection/secrets_handled/sending.py:44"
    patterns[0].apply      # "search" | "match" | "fullmatch" | "finditer"
    unread                 # functions that build a pattern from their own values, as "file.py:function"
"""

from __future__ import annotations

import ast
import dataclasses
import importlib
import pkgutil
import re
from pathlib import Path
from types import ModuleType
from typing import Any, Iterator

from plugins import blackbox
from plugins.blackbox.kernel.linear_search import AnyOf, Chain
from plugins.blackbox.kernel.linear_search.runs import FirstInRun

ROOT = Path(blackbox.__file__).parent
#: The packages (and modules) that read text an agent chose, before or after its action.
JUDGING = ("detection", "guard", "shields", "watch", "killlist", "audit", "overrides", "kernel", "agent_hooks", "ruleset")
_RE_CALLS = {"compile", "search", "match", "fullmatch", "finditer", "findall", "sub", "subn", "split"}
#: Methods that start again after each match (or failed start) behave like ``finditer``.
_REPEATING = {"finditer", "findall", "sub", "subn", "split"}
#: What stands for one expression without being one compiled pattern: measured whole, by its ``search``.
_SEARCHERS = (AnyOf, Chain, FirstInRun)
Engine = re.Pattern[str] | AnyOf | Chain | FirstInRun


@dataclasses.dataclass(frozen=True)
class Collected:
    """One pattern: where it is written, what runs it and how the code applies it."""

    where: str
    engine: Engine
    apply: str

    @property
    def source(self) -> str:
        return self.engine.pattern


def modules() -> list[ModuleType]:
    """Every importable module of the judging packages, in name order."""
    found = []
    for package in JUDGING:
        top = importlib.import_module(f"{blackbox.__name__}.{package}")
        found.append(top)
        for info in pkgutil.walk_packages(getattr(top, "__path__", []), top.__name__ + "."):
            if not info.name.endswith("__main__"):
                found.append(importlib.import_module(info.name))
    return found


def _held(value: Any, depth: int = 0) -> Iterator[Engine]:
    """The text patterns in *value*: itself, or inside containers and records."""
    if isinstance(value, _SEARCHERS):
        yield value
    elif isinstance(value, re.Pattern):
        if isinstance(value.pattern, str):
            yield value
    elif depth < 5 and isinstance(value, dict):
        for key, item in value.items():
            yield from _held(key, depth + 1)
            yield from _held(item, depth + 1)
    elif depth < 5 and isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            yield from _held(item, depth + 1)
    elif depth < 5 and dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            yield from _held(getattr(value, field.name, None), depth + 1)


def _apply_of(methods: set[str]) -> str:
    """The costliest way among *methods*; unknown use counts as a search from every place."""
    if not methods or methods & _REPEATING:
        return "finditer"
    return "search" if "search" in methods else "match" if "match" in methods else "fullmatch"


def _loop_names(tree: ast.Module) -> dict[str, set[str]]:
    """Loop variable → the names looped over (``for pattern, kind in _MATCHERS``)."""
    members: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.iter, ast.Name):
            for target in ast.walk(node.target):
                if isinstance(target, ast.Name):
                    members.setdefault(target.id, set()).add(node.iter.id)
    return members


def _uses(trees: dict[str, ast.Module]) -> dict[str, set[str]]:
    """Name of a pattern → the methods called on it anywhere (``NAME.search``, ``module.NAME.sub``)."""
    uses: dict[str, set[str]] = {}
    for tree in trees.values():
        members = _loop_names(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Attribute) and node.attr in _RE_CALLS):
                continue
            base = node.value
            name = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else ""
            if name and name != "re":
                for used in {name, *members.get(name, ())}:
                    uses.setdefault(used, set()).add(node.attr)
    return uses


def _calls(tree: ast.Module) -> Iterator[tuple[ast.Call, str, str, str]]:
    """Each ``re.<function>(…)`` call: the function's name, the global it is assigned to, the def it stands in."""
    named = {id(node.value): target.id for node in tree.body if isinstance(node, ast.Assign)
             for target in node.targets if isinstance(target, ast.Name)}
    named |= {id(node.value): node.target.id for node in tree.body
              if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)}
    inside = {id(child): node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
              for child in ast.walk(node)}
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _RE_CALLS
                and isinstance(node.func.value, ast.Name) and node.func.value.id in {"re", "_re"} and node.args):
            yield node, node.func.attr, named.get(id(node), ""), inside.get(id(node), "")


def _flags_node(call: ast.Call, function: str) -> ast.expr | None:
    position = {"compile": 1, "sub": 4, "subn": 4, "split": 3}.get(function, 2)
    for keyword in call.keywords:
        if keyword.arg == "flags":
            return keyword.value
    return call.args[position] if len(call.args) > position else None


def _value(node: ast.expr, module: ModuleType) -> Any:
    """What *node* evaluates to with the module's own names only (NameError for a local value)."""
    return eval(compile(ast.Expression(node), "<pattern>", "eval"), dict(vars(module)))   # our own source


class _Found:
    """The patterns found so far, one per source and flags, each with the costliest way it is applied."""

    _RANK = ("fullmatch", "match", "search", "finditer")

    def __init__(self) -> None:
        self.by_key: dict[tuple[str, int], Collected] = {}

    def add(self, where: str, engine: Engine, methods: set[str]) -> None:
        key = (engine.pattern, engine.flags if isinstance(engine, re.Pattern) else -1)
        known = self.by_key.get(key)
        apply = _apply_of(methods) if isinstance(engine, re.Pattern) else "search"
        if known is None or self._RANK.index(apply) > self._RANK.index(known.apply):
            self.by_key[key] = Collected(known.where if known else where, engine, apply)


def collect() -> tuple[list[Collected], list[str]]:
    """(every pattern, every function that builds a pattern from its own values)."""
    loaded = modules()
    trees = {str(module.__file__): ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8")) for module in loaded}
    uses, found, unread = _uses(trees), _Found(), []
    for module in loaded:
        path = str(module.__file__)
        file = str(Path(path).relative_to(ROOT))
        for call, function, name, inside in _calls(trees[path]):
            try:
                value = _value(call.args[0], module)
                flags_node = _flags_node(call, function)
                flags = _value(flags_node, module) if flags_node is not None else 0
            except NameError:
                unread.append(f"{file}:{inside}")
                continue
            if isinstance(value, (re.Pattern, str)):
                pattern = value if isinstance(value, re.Pattern) else re.compile(value, flags)
                found.add(f"{file}:{call.lineno}", pattern, uses.get(name, set()) if function == "compile" else {function})
    for module in loaded:
        for name, value in vars(module).items():
            for engine in _held(value):
                if not isinstance(engine, re.Pattern) or (engine.pattern, engine.flags) not in found.by_key:
                    found.add(f"{Path(str(module.__file__)).relative_to(ROOT)}:{name}", engine, uses.get(name, set()))
    return list(found.by_key.values()), sorted(set(unread))
