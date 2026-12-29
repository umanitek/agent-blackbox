"""The async client is typed (the industry benchmark's gap 14): ``blackbox/aio.pyi``, generated from the synchronous
client by ``plugins/blackbox/sdk/python/build_async_stub.py``, gives editors and type checkers every awaitable with its
real types; one synchronous implementation stays underneath.

Contracts:
* the committed stub is what the builder writes from the client now (it can not drift);
* the stub says what the runtime wrapper does: a member it writes ``async def`` is a coroutine function on the
  wrapper, a plain ``def`` is not, for the agent client, the owner client, every namespace they hold and the agent;
* every annotation in the stub resolves inside the package (no name a type checker would not find);
* the agent client is typed apart from the owner's: no owner namespace on it, every one on the owner's, and
  ``connect_async`` answers the one its ``as_agent`` asks for.
"""

from __future__ import annotations

import ast
import inspect
import subprocess
import sys
import types
import typing
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SDK_PYTHON = REPO / "plugins" / "blackbox" / "sdk" / "python"
STUB = SDK_PYTHON / "blackbox" / "aio.pyi"
if str(SDK_PYTHON) not in sys.path:
    sys.path.insert(0, str(SDK_PYTHON))

import blackbox
from blackbox import agent, aio, client


def _stub_classes() -> dict[str, ast.ClassDef]:
    tree = ast.parse(STUB.read_text(encoding="utf-8-sig"))
    return {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}


def _members(node: ast.ClassDef) -> dict[str, str]:
    """name -> "async" | "def" | "property" | "value" for one stub class."""
    found = {}
    for item in node.body:
        if isinstance(item, ast.AsyncFunctionDef):
            found[item.name] = "async"
        elif isinstance(item, ast.FunctionDef):
            decorated = any(isinstance(each, ast.Name) and each.id == "property" for each in item.decorator_list)
            found[item.name] = "property" if decorated else "def"
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            found[item.target.id] = "value"
    return found


def _inherited(classes: dict[str, ast.ClassDef], name: str) -> dict[str, str]:
    node = classes[name]
    members = {}
    for base in node.bases:
        if isinstance(base, ast.Name):
            members.update(_inherited(classes, base.id))
    members.update(_members(node))
    return members


def test_the_committed_stub_is_what_the_builder_writes_from_the_client():
    done = subprocess.run([sys.executable, "-I", str(SDK_PYTHON / "build_async_stub.py"), "--check"], capture_output=True,
                          text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


def _wrapped() -> list[tuple[str, object, str]]:
    """(stub class, runtime wrapper object, path) for the clients, every namespace they hold, and the agent."""
    owner, agent_client = aio.AsyncClient(client.Client(None)), aio.AsyncClient(client.AgentClient(None))
    found = [("AsyncClient", owner, "bb"), ("AsyncAgentClient", agent_client, "agent bb"),
             ("AsyncAgent", aio.AsyncAgent(agent.Agent(None, "stub")), "bb.agent()")]
    queue = [(owner, "bb"), (agent_client, "agent bb")]
    while queue:
        wrapper, path = queue.pop()
        for name, value in vars(wrapper._wrapped).items():
            if not name.startswith("_") and isinstance(getattr(wrapper, name), aio._Awaitable):
                inner = getattr(wrapper, name)
                found.append((f"Async{type(value).__name__}", inner, f"{path}.{name}"))
                queue.append((inner, f"{path}.{name}"))
    return found


def test_the_stub_says_what_the_runtime_wrapper_does():
    classes, wrong = _stub_classes(), []
    for stub_class, wrapper, path in _wrapped():
        assert stub_class in classes, f"{path}: no stub class {stub_class}"
        for name, kind in _inherited(classes, stub_class).items():
            if kind == "value" or kind == "property":
                continue
            actual = getattr(wrapper, name)
            if (kind == "async") != inspect.iscoroutinefunction(actual):
                wrong.append(f"{path}.{name}: the stub says {kind}, the wrapper answers {type(actual).__name__}")
        public = {name for name in dir(type(wrapper._wrapped)) if not name.startswith("_")}
        missing = public - set(_inherited(classes, stub_class))
        if missing:
            wrong.append(f"{path}: {sorted(missing)} not in the stub")
    assert not wrong, "\n".join(wrong)


def test_every_annotation_in_the_stub_resolves_inside_the_package():
    module = types.ModuleType("blackbox._aio_stub")
    module.__package__ = "blackbox"
    exec(compile(STUB.read_text(encoding="utf-8-sig"), str(STUB), "exec"), module.__dict__)
    resolved = 0
    for name, value in vars(module).items():
        if isinstance(value, type) and name.startswith("Async"):
            for member in vars(value).values():
                function = member.fget if isinstance(member, property) else member
                if callable(function):
                    typing.get_type_hints(function, module.__dict__)
                    resolved += 1
    assert resolved > 50
    assert set(module.__all__) <= set(vars(aio)) and set(module.__all__) <= set(vars(blackbox))


def test_the_agent_client_is_typed_apart_from_the_owners():
    classes = _stub_classes()
    agent_members, owner_members = _inherited(classes, "AsyncAgentClient"), _inherited(classes, "AsyncClient")
    owner_only = {"settings", "approvals", "shields", "jobs", "protection"}
    assert owner_only <= set(owner_members) and not owner_only & set(agent_members)
    # both have agents, typed apart: the agent's own session only, the owner's every one
    assert "agents" in agent_members and "agents" in owner_members
    assert "list" not in _members(classes["AsyncOwnAgents"]) and "list" in _members(classes["AsyncAgents"])
    assert agent_members["agent"] == "def"   # bb.agent() makes no request: not awaited
    overloads = [node for node in ast.parse(STUB.read_text(encoding="utf-8-sig")).body
                 if isinstance(node, ast.AsyncFunctionDef) and node.name == "connect_async"]
    answers = {ast.unparse(node.args.kwonlyargs[0].annotation): ast.unparse(node.returns) for node in overloads}
    assert answers == {"Literal[True]": "AsyncAgentClient", "Literal[False]": "AsyncClient", "bool": "AsyncAgentClient"}


def test_the_async_change_is_typed_as_the_runtime_one_waits():
    """A change's result from the async client: its wait awaited (``AsyncChange``), and every call that answers a
    change is typed so."""
    members = _members(_stub_classes()["AsyncChange"])
    assert members == {"applied": "property", "value": "property", "approval": "property", "replayed": "property",
                       "wait": "async"}
    assert inspect.iscoroutinefunction(aio.AsyncChange.wait)
    assert all(isinstance(inspect.getattr_static(aio.AsyncChange, name), property) for name in ("applied", "value", "approval"))
    assert " -> Change[" not in STUB.read_text(encoding="utf-8-sig")


@pytest.mark.parametrize("name", ["AsyncAgentClient", "AsyncChange", "AsyncClient"])
def test_the_stubs_names_exist_at_runtime(name):
    assert getattr(blackbox, name) is getattr(aio, name)
