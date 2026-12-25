"""What the SDK-caller guard (``test_blackbox_sdk_callers_use_real_names``) reads and how: the SDK's real names, the
names the 1.10 layout retired, the files that reach the SDK, and the three scans. Read that test's docstring for why.

Usage (tests only)::

    names = Names.of_the_sdk()
    names.retired_uses(text)           # [(line, name)] of a retired name used anywhere in *text*
    python_misnamed(path, names)       # [(line, name)] of an attribute of an SDK object the SDK does not have
    script_calls(line, names)          # [(namespace or "", name)] of each call off a client in a script line
"""

from __future__ import annotations

import ast
import dataclasses
import functools
import inspect
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple, Optional

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
#: The 1.10 layout's renames: each old call's path (Python spelling) and the path it has now, kept beside placement.json.
RENAMED: dict[str, str] = json.loads((SDK / "renamed_1_10.json").read_text(encoding="utf-8"))["renamed"]
#: A method of a common built-in type (Python's dict, list, str, set; JavaScript's Array, Object, Promise, Map): a name
#: these have is too common to refuse wherever it is written.
BUILT_IN = (set(dir(dict)) | set(dir(list)) | set(dir(str)) | set(dir(set))
            | {"map", "forEach", "push", "then", "catch", "finally", "freeze", "keys", "values", "entries", "filter",
               "find", "some", "every", "includes", "join", "slice", "assign", "get", "set", "has", "delete", "add"})
#: (retired name, receiver) of the plugin's own objects that still have the name: the engine's approvals store
#: (``store.waiting()``, ``approvals.STORE.waiting()``, ``approvals.GATE.waiting()``) is not the SDK's namespace.
OWN_OBJECTS = {("waiting", "store"), ("waiting", "STORE"), ("waiting", "GATE")}
#: The plugin's top-level packages: a dotted word that starts with one (``engine.instances``) is a module path.
PLUGIN_PACKAGES = {path.name for path in (REPO / "plugins" / "blackbox").iterdir() if (path / "__init__.py").is_file()}
#: Python files that reach the SDK: a file with one of these is read.
REACHES_SDK = re.compile(r"bundled_sdk|blackbox_sdk_bundled|^\s*(?:import blackbox\b|from blackbox(?:\.| import))",
                         re.MULTILINE)
#: A dotted word (``approvals.waiting``, ``engine.instances``) that does not continue a chain (no ``.`` or ``)`` before):
#: the quote it opens with, if any, the word, and the ``(`` right after it when it is called.
DOTTED = re.compile(r"(?<![\w.)\]])([\"'`]?)([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)(\()?")
#: The TypeScript methods the SDK's classes declare (``  withIdempotencyKey<R>(run...``).
TS_METHOD = re.compile(r"^\s+(?:async\s+)?([a-z]\w*)\s*(?:<[^>]*>)?\(", re.MULTILINE)


def camel(name: str) -> str:
    return re.sub(r"_([a-z])", lambda found: found.group(1).upper(), name)


class Names(NamedTuple):
    """The SDK's names, walked from its own owner and agent clients (nothing is connected)."""

    client: frozenset[str]                     # what a client has: its calls, namespaces and values
    by_namespace: dict[str, frozenset[str]]    # a namespace's attribute name -> what it has (calls, sub-namespaces)
    methods: frozenset[str]                    # every call anywhere (Python, and the TypeScript classes' own)
    fields: frozenset[str]                     # every record field
    operations: frozenset[str]                 # every operation id (``approvals.waiting``): never a call
    retired: frozenset[str]                    # an old name no call, namespace, field or built-in method has
    retired_calls: frozenset[str]              # an old name that is now only a field or a namespace: never called
    subspaces: dict[str, frozenset[str]]       # "client" or a namespace's name -> the namespaces it holds (never calls)

    @classmethod
    @functools.cache
    def of_the_sdk(cls) -> Names:
        if str(SDK / "python") not in sys.path:
            sys.path.insert(0, str(SDK / "python"))
        from blackbox import client, models, namespaces, routes
        by_namespace: dict[str, set[str]] = {}
        subspaces: dict[str, set[str]] = {}
        methods: set[str] = set()

        def walk(holder: object, level: str, depth: int) -> None:
            for name in (each for each in dir(holder) if not each.startswith("_")):
                value = getattr(holder, name, None)
                if isinstance(value, namespaces._Namespace):
                    subspaces.setdefault(level, set()).add(name)
                    by_namespace.setdefault(name, set()).update(each for each in dir(value) if not each.startswith("_"))
                    if depth < 5:
                        walk(value, name, depth + 1)
                elif callable(value):
                    methods.add(name)

        owner, agent = client.Client(None), client.AgentClient(None)
        walk(owner, "client", 0)
        walk(agent, "client", 0)
        methods |= {name for source in (SDK / "typescript" / "src").glob("*.ts")
                    for name in TS_METHOD.findall(source.read_text(encoding="utf-8"))}
        fields = {field.name for _, record in inspect.getmembers(models, inspect.isclass)
                  if dataclasses.is_dataclass(record) for field in dataclasses.fields(record)}
        table = routes.ROUTES.values() if isinstance(routes.ROUTES, dict) else routes.ROUTES
        retired, retired_calls = set(), set()
        for old in RENAMED:
            spellings = {old.rsplit(".", 1)[1], camel(old.rsplit(".", 1)[1])}
            if spellings & (methods | BUILT_IN):
                continue   # still a call somewhere, or a built-in's: the chain checks and the end-to-end tests hold it
            elsewhere = spellings & (fields | set(by_namespace) | {camel(each) for each in fields | set(by_namespace)})
            (retired_calls if elsewhere else retired).update(spellings)
        return cls(frozenset(dir(owner)) | frozenset(dir(agent)), {k: frozenset(v) for k, v in by_namespace.items()},
                   frozenset(methods), frozenset(fields), frozenset(each.operation for each in table),
                   frozenset(retired), frozenset(retired_calls), {k: frozenset(v) for k, v in subspaces.items()})

    def without_ids(self, line: str) -> str:
        """*line* with each operation id written as a string (in quotes or backticks: ``"approvals.waiting"``) and each plugin module path (``engine.instances``) taken out. A dotted word that is called is always kept:
        an old call's path IS an operation id (``approvals.waiting()`` on a held ``approvals``)."""
        def keep(found: re.Match) -> str:
            quote, word, call = found.groups()
            if call:
                return found.group(0)
            operation = bool(quote) and word in self.operations
            return quote + " " if operation or word.split(".", 1)[0] in PLUGIN_PACKAGES else found.group(0)
        return DOTTED.sub(keep, line)

    def retired_uses(self, text: str) -> list[tuple[int, str]]:
        """(line, name) of each retired name *text* uses: an attribute (called or not, on any receiver) or a ``getattr``
        of a :attr:`retired` one, and a call of a :attr:`retired_calls` one (``.waiting(``, ``getattr(x, "waiting")(``,
        ``x["waiting"](``), but on :data:`OWN_OBJECTS`. WHY not every string: a retired name is often a plain word
        too (a URL's ``instances``, the ``requests`` package, a page's ``"blocks"``); a string reaches an SDK object
        only through ``getattr`` or a subscript that is called."""
        anywhere = "|".join(sorted(self.retired, key=len, reverse=True))
        called = "|".join(sorted(self.retired_calls, key=len, reverse=True))
        # WHY \??\.? around each "(": JavaScript's optional chaining calls as ?.( (engine()?.approvals?.waiting?.()).
        pattern = re.compile(rf"(\w*)\??\.({anywhere})\b|getattr\([^()]*,\s*[\"']({anywhere})[\"']"
                             rf"|(\w*)\??\.({called})\s*\??\.?\s*\("
                             rf"|getattr\([^()]*,\s*[\"']({called})[\"']\s*\)\s*\(|\[[\"']({anywhere}|{called})[\"']\]\s*\??\.?\s*\(")
        found_uses = []
        for number, line in enumerate(text.splitlines(), 1):
            for found in pattern.finditer(self.without_ids(line)):
                receiver = found.group(1) or found.group(4) or ""
                name = next(found.group(group) for group in (2, 3, 5, 6, 7) if found.group(group))
                if (name, receiver) not in OWN_OBJECTS:
                    found_uses.append((number, name))
        return found_uses

    def namespace_only(self, level: str, name: str) -> bool:
        """Whether *name*, on an SDK object at *level*, is a namespace it holds, never one of its calls (so calling
        it is wrong: ``bb.shields.network.ssh()``). For "any", only a name that is a namespace everywhere it is."""
        if level == "any":
            return name in self.by_namespace and name not in self.methods
        return name in self.subspaces.get(level, frozenset())

    def at(self, level: str) -> frozenset[str]:
        """What an SDK object at *level* has: "client", a namespace's attribute name, or "any" (a namespace of unknown
        kind: every name a client or a namespace has)."""
        if level == "client":
            return self.client
        if level == "any":
            return self.client.union(*self.by_namespace.values())
        return self.by_namespace[level]


class _Tracker(ast.NodeVisitor):
    """Follows the SDK objects a Python file holds, scope by scope: a root, a client from any ``connect()``, and every
    variable given one or a namespace of one (``approvals = owner.approvals``). Flags each attribute of one, called or
    not, and each ``getattr`` of one, that the SDK object does not have."""

    def __init__(self, roots: dict[str, str], functions: dict[str, ast.AST], given: dict[str, dict[str, str]]) -> None:
        self.roots, self.names, self.found = roots, Names.of_the_sdk(), []
        self.scope: dict[str, str] = dict(roots)
        #: The file's own functions, and what each parameter was handed by a call in the file (``run(owner)``).
        self.functions, self.given = functions, given

    def level(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Name):
            return self.scope.get(node.id)
        if isinstance(node, ast.Call):
            func = node.func
            if (isinstance(func, ast.Attribute) and func.attr == "connect") or (isinstance(func, ast.Name) and func.id == "connect"):
                return "client"
            if isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                return self._step(node.args[0], str(node.args[1].value))
            return None
        if isinstance(node, ast.Attribute):
            return self._step(node.value, node.attr)
        return None

    def _step(self, holder: ast.AST, name: str) -> Optional[str]:
        level = self.level(holder)
        if level is not None and name in self.names.by_namespace and name in self.names.at(level):
            return name
        return None

    def _check(self, node: ast.AST, holder: ast.AST, name: str, called: bool = False) -> None:
        """Flags *name* on *holder* when its SDK object does not have it, or when it is called and is a namespace
        (``bb.shields.network.ssh()``: a namespace is never a call)."""
        level = self.level(holder)
        if level is not None and not name.startswith("_") and (
                name not in self.names.at(level) or (called and self.names.namespace_only(level, name))):
            self.found.append((node.lineno, name))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        outer, self.scope = self.scope, {**self.roots, **self.given.get(node.name, {})}
        self.generic_visit(node)
        self.scope = outer

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        level = self.level(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if level is None:
                    self.scope.pop(target.id, None)
                else:
                    self.scope[target.id] = level

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self._check(node, node.value, node.attr)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2 \
                and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            self._check(node, node.args[0], node.args[1].value, called=True)
        elif isinstance(func, ast.Attribute):
            self._check(node, func.value, func.attr, called=True)
        elif isinstance(func, ast.Name) and func.id in self.functions:
            self._hand(self.functions[func.id], node)
        self.generic_visit(node)

    def _hand(self, function: ast.AST, call: ast.Call) -> None:
        """Records what this call hands the file's own *function*: a client or a namespace given to a parameter."""
        parameters = [each.arg for each in (*function.args.posonlyargs, *function.args.args)]
        handed = list(zip(parameters, call.args)) + [(each.arg, each.value) for each in call.keywords if each.arg]
        for parameter, value in handed:
            level = self.level(value)
            if level is not None:
                self.given.setdefault(function.name, {})[parameter] = level


def python_misnamed(path: Path, roots: dict[str, str], text: Optional[str] = None) -> list[tuple[int, str]]:
    """(line, name) of each attribute of an SDK object in *path* (or *text*) that the SDK does not have, or of a
    namespace called as if it were a call. A parameter that a call in the file hands a client or a namespace is
    followed too, so the file is read again until what is handed stops growing."""
    tree = ast.parse(path.read_text(encoding="utf-8") if text is None else text)
    functions = {node.name: node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    given: dict[str, dict[str, str]] = {}
    for _ in range(4):   # a chain of hand-offs deeper than four functions is not followed
        before = {name: dict(each) for name, each in given.items()}
        tracker = _Tracker(roots, functions, given)
        tracker.visit(tree)
        if given == before:
            break
    return sorted(set(tracker.found))


def tracked_files(*patterns: str) -> list[Path]:
    listed = subprocess.run(["git", "ls-files", "--", *patterns], cwd=REPO, capture_output=True, text=True, check=True)
    return [REPO / line for line in listed.stdout.splitlines() if line]
