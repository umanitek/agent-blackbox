"""Write the async client's type stub, ``blackbox/aio.pyi``, from the synchronous client it wraps.

Usage::

    python plugins/blackbox/sdk/python/build_async_stub.py           # rewrite blackbox/aio.pyi
    python plugins/blackbox/sdk/python/build_async_stub.py --check   # exit 1 when the committed stub is out of date

``AsyncClient`` runs the one synchronous client in a worker thread (``blackbox/aio.py``), so at runtime every call is
awaitable but an editor or a type checker sees only ``Any``. The stub gives them the real shapes:
``async def recent(...) -> Page[Finding]``, one class per namespace (``AsyncFindings``, ``AsyncShields`` …), the agent
client and the owner client apart, and ``connect_async``'s overloads as ``connect``'s. It is generated, never edited by
hand: ``tests/plugins/test_blackbox_sdk_async_types.py`` builds it again and fails when the committed copy differs, so
the stub can not drift from the client.

How: a client is built with no connection (its constructor only makes its namespaces), and each namespace it holds is
read from the object, so the stub names exactly the namespaces a client has. Each public method keeps its parameters
and annotations as written; a call becomes ``async def`` (the wrapper awaits it in a thread), a method that yields
becomes a plain ``def`` answering ``AsyncIterator`` (the wrapper steps it in a thread), and the names the wrapper
passes through as they are (``home``, ``scope``, the agent's ``guard`` …) stay synchronous. Every name an annotation
uses is imported from where the client's own module found it. A Builder: the client is read once and the stub is
assembled from it. Standard library only; it ships nowhere (it lives outside the ``blackbox`` package).
"""

from __future__ import annotations

import builtins
import inspect
import re
import sys
import types
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

HERE = Path(__file__).resolve().parent
STUB = HERE / "blackbox" / "aio.pyi"
GENERATED = "# Generated from the synchronous client by plugins/blackbox/sdk/python/build_async_stub.py: do not edit by hand."
#: A dotted name in an annotation; its first part is what the defining module must know.
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
#: Annotation words that need no import.
_BUILTIN = frozenset(dir(builtins)) | {"None"}


@dataclass
class _Imports:
    """The imports the stub needs, keyed by the name they bind (one source per name)."""

    lines: dict[str, str] = field(default_factory=dict)

    def need(self, annotation: str, scope: dict[str, Any]) -> None:
        for dotted in _NAME.findall(annotation):
            head = dotted.split(".")[0]
            if head in _BUILTIN or head in self.lines:
                continue
            # WHY the package as a fallback: a name the module imports only for type checkers (``TYPE_CHECKING``)
            # is not in its globals at runtime; the package's own entry exports it.
            package = sys.modules.get("blackbox")
            value = scope[head] if head in scope else getattr(package, head, None)
            if value is None:
                raise LookupError(f"annotation name {head!r} is not known where it is used")
            self.lines[head] = _import_line(head, value)

    def text(self) -> str:
        return "\n".join(sorted(set(self.lines.values())))


def _import_line(name: str, value: Any) -> str:
    if isinstance(value, types.ModuleType):
        if value.__name__.startswith("blackbox."):
            return f"from . import {value.__name__.split('.', 1)[1]}" + ("" if value.__name__.endswith("." + name) else f" as {name}")
        return f"import {value.__name__}" + ("" if value.__name__ == name else f" as {name}")
    module = getattr(value, "__module__", "") or ""
    if module == "typing" or value is getattr(typing, name, None):
        return f"from typing import {name}"
    if module.startswith("blackbox."):
        return f"from .{module.split('.', 1)[1]} import {name}"
    if module == "blackbox":
        return f"from . import {name}"
    return f"from {module} import {name}"


def _annotation(raw: Any) -> str:
    """An annotation as written (the client's modules use ``from __future__ import annotations``: strings)."""
    if raw is inspect.Parameter.empty:
        return ""
    return raw if isinstance(raw, str) else inspect.formatannotation(raw)


def _parameters(function: Callable[..., Any], imports: _Imports) -> str:
    """*function*'s parameters as a stub writes them: annotations kept, every default ``...``."""
    scope = getattr(function, "__globals__", {})
    parts: list[str] = []
    star_done = False
    for parameter in inspect.signature(function).parameters.values():
        if parameter.kind is parameter.KEYWORD_ONLY and not star_done:
            parts.append("*")
            star_done = True
        if parameter.kind is parameter.VAR_POSITIONAL:
            star_done = True
        prefix = {parameter.VAR_POSITIONAL: "*", parameter.VAR_KEYWORD: "**"}.get(parameter.kind, "")
        annotation = _annotation(parameter.annotation)
        if annotation:
            imports.need(annotation, scope)
        text = prefix + parameter.name + (f": {annotation}" if annotation else "")
        if parameter.default is not parameter.empty:
            text += " = ..."
        parts.append(text)
    return ", ".join(parts)


def _returns(function: Callable[..., Any], imports: _Imports) -> str:
    annotation = _annotation(inspect.signature(function).return_annotation) or "Any"
    imports.need(annotation, getattr(function, "__globals__", {}))
    if annotation == "Any":
        imports.lines.setdefault("Any", "from typing import Any")
    return annotation


@dataclass
class _Class:
    """One stub class: its name, its base and its members' lines."""

    name: str
    base: str
    doc: str
    members: list[str]


class StubBuilder:
    """Builds the stub text: :meth:`namespace` for each namespace class reached, :meth:`wrapper` for the clients and
    the agent, then :meth:`text`."""

    def __init__(self) -> None:
        self.imports = _Imports({"AsyncIterator": "from typing import AsyncIterator", "overload": "from typing import overload",
                                 "Literal": "from typing import Literal"})
        self.classes: dict[type, _Class] = {}
        self.order: list[type] = []

    def _methods(self, owner: type, own_only: bool, plain: Iterable[str] = ()) -> list[str]:
        lines = []
        for name, member in sorted((owner.__dict__ if own_only else dict(inspect.getmembers(owner))).items()):
            if name.startswith("_"):
                continue
            static = inspect.getattr_static(owner, name)
            if isinstance(static, property):
                lines += ["    @property", f"    def {name}(self) -> {_returns(static.fget, self.imports)}: ..."]
                continue
            if not inspect.isfunction(member):
                continue
            target = inspect.unwrap(member)
            signature = f"{name}({_parameters(member, self.imports)})"
            returns = _returns(member, self.imports) if not hasattr(member, "__wrapped__") else self._wrapped_return(member)
            if name in plain:
                lines.append(f"    def {signature} -> {returns}: ...")
            elif inspect.isgeneratorfunction(target):
                item = returns[len("Iterator["):-1] if returns.startswith("Iterator[") else "Any"
                lines.append(f"    def {signature} -> AsyncIterator[{item}]: ...")
            else:
                lines.append(f"    async def {signature} -> {_async_answer(returns)}: ...")
        return lines

    def _wrapped_return(self, member: Callable[..., Any]) -> str:
        """A decorated method's return as callers see it (a ``contextmanager``: a context manager of what it yields)."""
        inner = _returns(inspect.unwrap(member), self.imports)
        if inner.startswith("Iterator["):
            self.imports.lines["AbstractContextManager"] = "from contextlib import AbstractContextManager"
            return f"AbstractContextManager[{inner[len('Iterator['):-1]}]"
        return inner

    def namespace(self, kind: type, instance: Any) -> str:
        """The stub class of namespace *kind* (and of every namespace *instance* holds); its name."""
        if kind not in self.classes:
            bases = [base for base in kind.__bases__ if base.__name__ != "_Namespace"]
            base = self.namespace(bases[0], instance) if bases else ""
            entry = _Class(f"Async{kind.__name__}", base, f"Awaitable :class:`blackbox.namespaces.{kind.__name__}`.", [])
            self.classes[kind] = entry
            entry.members = self._held(instance, own=vars(instance)) + self._methods(kind, own_only=bool(bases))
            self.order.append(kind)
        return self.classes[kind].name

    def _held(self, instance: Any, own: dict[str, Any]) -> list[str]:
        """Read-only properties for the namespaces *instance* holds (a property: a subclass may narrow it)."""
        from blackbox.namespaces import _Namespace
        lines = []
        for name, value in sorted(own.items()):
            if not name.startswith("_") and isinstance(value, _Namespace):
                lines += ["    @property", f"    def {name}(self) -> {self.namespace(type(value), value)}: ..."]
        return lines

    def wrapper(self, name: str, base: str, kind: type, instance: Any, plain: Iterable[str], doc: str,
                inherited: Iterable[str] = ()) -> None:
        """A client or agent wrapper class: the namespaces *instance* holds that its base does not, and *kind*'s
        methods (its own only, when it has a stub base)."""
        held = {key: value for key, value in vars(instance).items() if key not in set(inherited)}
        values = [f"    {key}: {type(value).__name__}" for key, value in sorted(held.items())
                  if key in set(plain) and not callable(value) and type(value).__module__ == "builtins"]
        entry = _Class(name, base, doc, values + self._held(instance, held)
                       + self._methods(kind, own_only=bool(base), plain=plain))
        self.classes[type(name, (), {})] = entry
        self.order.append(next(reversed(self.classes)))

    def text(self, tail: str) -> str:
        body = []
        for kind in self.order:
            entry = self.classes[kind]
            body += ["", "", f"class {entry.name}{f'({entry.base})' if entry.base else ''}:", f'    """{entry.doc}"""', ""]
            body += entry.members or ["    ..."]
        rest = "\n".join([ASYNC_CHANGE, *body, tail])
        code = re.sub(r'"[^"\n]*"', "", re.sub(r'"""[\s\S]*?"""', "", rest))   # names in docs are no use
        used = [line for line in self.imports.text().split("\n") if re.search(rf"(?<![\w.]){re.escape(line.split()[-1])}\b", code)]
        return "\n".join([GENERATED, "", *used, rest]) + "\n"   # WHY filtered: only the names the stub uses


def _async_answer(returns: str) -> str:
    """What awaiting a call answers: a change's result is the async client's own (``AsyncChange``: its wait is
    awaited), everything else as the synchronous method answers."""
    return "AsyncChange" + returns[len("Change"):] if returns == "Change" or returns.startswith("Change[") else returns


#: The async client's own change result (``aio.AsyncChange``), as the stub types it.
ASYNC_CHANGE = '''

_Record = TypeVar("_Record")


class AsyncChange(Generic[_Record]):
    """A change's result from the async client: as :class:`blackbox.Change`, its ``wait`` awaited."""

    @property
    def applied(self) -> bool: ...
    @property
    def value(self) -> Optional[_Record]: ...
    @property
    def approval(self) -> Optional[models.Approval]: ...
    @property
    def replayed(self) -> bool: ...
    async def wait(self, *, timeout: float = ..., poll_every: float = ...) -> AsyncChange[_Record]: ...'''


def _connect_overloads(builder: StubBuilder) -> str:
    """``connect_async`` as ``connect``'s implementation takes, one overload per kind of client."""
    from blackbox import client
    signature = inspect.signature(client.connect)
    keywords = [parameter for name, parameter in signature.parameters.items() if name != "as_agent"]
    rest = ", ".join(f"{p.name}: {_annotation(p.annotation)} = ..." for p in keywords)
    for parameter in keywords:
        builder.imports.need(_annotation(parameter.annotation), client.connect.__globals__)
    return "\n".join([
        "", "",
        "@overload",
        f"async def connect_async(*, as_agent: Literal[True], {rest}) -> AsyncAgentClient: ...",
        "@overload",
        f"async def connect_async(*, as_agent: Literal[False] = ..., {rest}) -> AsyncClient: ...",
        "@overload",
        f"async def connect_async(*, as_agent: bool = ..., {rest}) -> AsyncAgentClient: ...",
        "", "",
        '__all__ = ["AsyncAgent", "AsyncAgentClient", "AsyncChange", "AsyncClient", "connect_async"]',
    ])


def build() -> str:
    """The stub's text, from the client in this folder."""
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    from blackbox import agent, aio, client
    builder = StubBuilder()
    for name, line in (("Generic", "from typing import Generic"), ("TypeVar", "from typing import TypeVar"),
                       ("models", "from . import models"), ("Optional", "from typing import Optional")):
        builder.imports.lines[name] = line
    agent_client, owner_client = client.AgentClient(None), client.Client(None)
    plain = aio._PLAIN
    builder.wrapper("AsyncAgent", "", agent.Agent, agent.Agent(None, "stub"), aio.AsyncAgent.PLAIN,
                    "Awaitable :class:`blackbox.Agent`: ``await agent.check(...)``; ``guard`` stays as it is.")
    builder.wrapper("AsyncAgentClient", "", client.AgentClient, agent_client, plain,
                    "Awaitable :class:`blackbox.AgentClient`: what ``connect_async(as_agent=True)`` answers.")
    owner = builder.classes[next(reversed(builder.classes))]
    owner.members = [line.replace("    async def agent(", "    def agent(").replace(") -> Agent: ...", ") -> AsyncAgent: ...")
                     if line.startswith("    async def agent(") else line for line in owner.members]
    builder.wrapper("AsyncClient", "AsyncAgentClient", client.Client, owner_client, plain,
                    "Awaitable :class:`blackbox.Client`: what ``connect_async()`` answers, every namespace.",
                    inherited=[key for key, value in vars(agent_client).items() if type(value) is type(vars(owner_client)[key])])
    return builder.text(_connect_overloads(builder))


def main(arguments: list[str]) -> int:
    text = build()
    if "--check" in arguments:
        if STUB.read_text(encoding="utf-8-sig") != text:
            print(f"{STUB.relative_to(HERE)} is out of date: run {Path(__file__).name}")
            return 1
        return 0
    STUB.write_text(text, encoding="utf-8")
    print(f"wrote {STUB.relative_to(HERE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
