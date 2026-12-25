"""Every engine SDK call lives in its one place, in both clients, and reaches its v1 operation (the namespace layout of
1.10, the founder's decisions of 2026-12-24: every shield under ``bb.shields``, a place holds up to about 15 calls).

The table is ``plugins/blackbox/sdk/placement.json``: each call's path (Python spelling; TypeScript's is the same path
camel-cased) and the operation it reaches. Held to it:

- every v1 operation is reached by a call in the table, except the few it names as no call's (``bb.health()``,
  ``bb.check()``, the hook runner's own route);
- each call, made on a client whose requests are recorded, sends exactly its operation's method and path;
- the person's client holds exactly the table's calls, and an agent's client exactly the ones the table gives agents:
  no call left in an old place, no old name kept beside a new one, no owner-only call on an agent's client.

The calls are made, not read: a recording client answers each request by raising, so no engine is needed and nothing is
decoded.
"""

from __future__ import annotations

import inspect
import json
import types
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import client, events, namespaces, routes

TABLE = json.loads((SDK / "placement.json").read_text(encoding="utf-8"))
CALLS: dict[str, dict] = TABLE["calls"]
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
NEEDS_TSX = pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
#: Calls that start a background reader instead of sending a request where they are called (``events.on``): held to
#: their place, not made here; ``events.read`` and ``events.stream`` reach the same operation.
NOT_MADE = {"events.on"}


class _Sent(Exception):
    """Raised by the recording client after it records a request, so no answer is ever decoded."""


def _operation(method: str, path: str) -> str:
    found = [route.operation for route, pattern in namespaces._PATTERNS if route.method == method and pattern.match(path)]
    assert len(found) == 1, (method, path, found)
    return found[0]


def _camel(path: str) -> str:
    return ".".join(re.sub(r"_([a-z])", lambda m: m.group(1).upper(), part) for part in path.split("."))


def test_every_operation_is_reached_by_a_call_in_the_table():
    reached = {entry["op"] for entry in CALLS.values()}
    every = {route.operation for route in routes.ROUTES}
    assert reached | set(TABLE["not_a_call"]) == every
    assert not reached & set(TABLE["not_a_call"])
    assert set(TABLE["agent"]) <= set(CALLS)


# -- the Python client ---------------------------------------------------------------------------------------------

def _recording(kind: type) -> tuple[object, list[tuple[str, str]]]:
    """A *kind* client (``Client`` or ``AgentClient``) whose every request is recorded and then refused."""
    sent: list[tuple[str, str]] = []
    made = kind(types.SimpleNamespace(options=client.ClientOptions()))   # a link with options only: nothing is sent

    def request(method, path, **_options):
        sent.append((method, path))
        raise _Sent()
    made.request = request
    return made, sent


def _calls_of(node: object, prefix: str = "") -> set[str]:
    """Every public call reachable from *node*'s namespaces, as dotted paths."""
    found = set()
    for name, value in vars(node).items():
        if name.startswith("_") or not isinstance(value, (namespaces._Namespace, events.Events)):
            continue
        path = f"{prefix}{name}"
        found |= {f"{path}.{method}" for method, _ in inspect.getmembers(type(value), inspect.isfunction)
                  if not method.startswith("_")}
        found |= _calls_of(value, f"{path}.")
    return found


def _make(bb: object, path: str, entry: dict) -> None:
    target = bb
    for part in path.split("."):
        target = getattr(target, part)
    signature = inspect.signature(target)
    args = list(entry.get("args", []))
    required = [p for p in signature.parameters.values() if p.default is inspect.Parameter.empty
                and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    args += ["x"] * (len(required) - len(args))
    try:
        answer = target(*args, **entry.get("kwargs", {}))
        if hasattr(answer, "__next__") or isinstance(answer, events.EventStream):   # jobs.watch, events.stream
            next(iter(answer))   # its first read
    except _Sent:
        pass


@pytest.mark.parametrize("path", sorted(set(CALLS) - NOT_MADE))
def test_each_python_call_reaches_its_operation(path):
    bb, sent = _recording(client.Client)
    _make(bb, path, CALLS[path])
    assert sent, f"{path} sent nothing"
    assert _operation(*sent[0]) == CALLS[path]["op"]


def test_the_python_clients_hold_exactly_the_tables_calls():
    owner, _ = _recording(client.Client)
    agent, _ = _recording(client.AgentClient)
    assert _calls_of(owner) == set(CALLS)
    assert _calls_of(agent) == set(TABLE["agent"])


# -- the TypeScript client -----------------------------------------------------------------------------------------

HARNESS = r"""
import { AgentClient, Client } from "%(src)s/client.ts";
const table = %(table)s;
const notMade = new Set(%(not_made)s);
class Sent extends Error {}
function recording(Kind) {
  const sent = [];
  const made = new Kind({ options: { timeoutMs: 1000 } });   // a link with options only: nothing is sent
  made.request = async (method, path) => { sent.push([method, path]); throw new Sent(); };
  return { made, sent };
}
const camel = (path) => path.split(".").map((part) => part.replace(/_([a-z])/g, (_, c) => c.toUpperCase())).join(".");
function callsOf(node, prefix = "", root = node) {
  const found = [];
  for (const [name, value] of Object.entries(node)) {
    if (!value || typeof value !== "object" || Array.isArray(value) || name.startsWith("_") || value === root) continue;
    let proto = Object.getPrototypeOf(value);
    if (!proto || proto === Object.prototype) continue;
    const methods = new Set();
    for (; proto && proto !== Object.prototype; proto = Object.getPrototypeOf(proto)) {
      if ("fetchOne" in proto && Object.getPrototypeOf(proto) === Object.prototype) break;   // the base Namespace's helpers
      for (const key of Object.getOwnPropertyNames(proto)) {
        if (key !== "constructor" && typeof Object.getOwnPropertyDescriptor(proto, key).value === "function") methods.add(key);
      }
    }
    for (const method of methods) found.push(prefix + name + "." + method);
    found.push(...callsOf(value, prefix + name + ".", root));
  }
  return found;
}
const reached = {};
for (const [path, entry] of Object.entries(table.calls)) {
  if (notMade.has(path)) continue;
  const { made, sent } = recording(Client);
  let target = made, owner = made;
  for (const part of camel(path).split(".")) { owner = target; target = target?.[part]; }
  if (typeof target !== "function") { reached[path] = "missing"; continue; }
  const args = entry.ts ?? entry.args ?? [];
  while (args.length < target.length) args.push("x");
  try {
    const answer = target.apply(owner, args);
    if (answer && typeof answer[Symbol.asyncIterator] === "function") await answer[Symbol.asyncIterator]().next();
    else await answer;
  } catch (error) { if (!(error instanceof Sent)) reached[path] = "threw " + error; }
  if (!(path in reached)) reached[path] = sent[0] ?? null;
}
process.stdout.write(JSON.stringify({ reached, owner: callsOf(recording(Client).made).sort(),
                                      agent: callsOf(recording(AgentClient).made).sort() }));
"""


@pytest.fixture(scope="module")
def typescript(tmp_path_factory):
    if TSX is None:
        pytest.skip("tsx runs the SDK's TypeScript (npm install in the main checkout)")
    script = tmp_path_factory.mktemp("placement") / "placement.mts"
    script.write_text(HARNESS % {"src": (SDK / "typescript" / "src").as_uri(), "table": json.dumps(TABLE),
                                 "not_made": json.dumps(sorted(NOT_MADE))}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=180, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@NEEDS_TSX
def test_each_typescript_call_reaches_its_operation(typescript):
    wrong = {}
    for path in sorted(set(CALLS) - NOT_MADE):
        sent = typescript["reached"].get(path)
        if not isinstance(sent, list) or _operation(*sent) != CALLS[path]["op"]:
            wrong[_camel(path)] = sent
    assert wrong == {}


@NEEDS_TSX
def test_the_typescript_clients_hold_exactly_the_tables_calls(typescript):
    assert set(typescript["owner"]) == {_camel(path) for path in CALLS}
    assert set(typescript["agent"]) == {_camel(path) for path in TABLE["agent"]}
