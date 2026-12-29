"""Both clients send every field of a change's request record (the guard the dropped ``ports``, ``row`` and settings
fields called for: the namespaces build each body by hand, so a field the contract gains can be left out).

For every v1 operation that takes a body, each client's method is called with EVERY field of its request record set
(the field lists and their values come from the engine's contract, ``engine.models.fields_of``; never written here),
on a connection that keeps what is sent, and the body sent must carry every field, nested records' fields too. The call
table below says only HOW each method is called. Completeness: an operation with a body that has no entry in a client's
table fails, so a new method can not slip past; an operation no namespace sends is named in :data:`NOT_A_NAMESPACE`
with the test that covers it, and a field left out on purpose in :data:`LEFT_OUT` with its reason.

Each method is called twice (:data:`SAMPLES`): every field truthy, then every field falsy (False, 0, "", [], {}), so a
client that drops an explicit false or zero is caught; on the falsy pass a field may be left out only when its value
is the record's own default (leaving it out then means the same to the engine). The TypeScript half needs node: it is
skipped, with the reason, on a machine without it, and fails in CI (``CI`` set) rather than skip.
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, Callable

import pytest
from _blackbox_loader import load_blackbox
from _node_check import node as node_check

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import models as client_models
from blackbox import namespaces
from blackbox._namespaces.approvals import Approvals
from blackbox._namespaces.network import NetworkShield
from blackbox._namespaces.notifications import Notifications
from blackbox._namespaces.permissions import Permissions
from blackbox._namespaces.settings import Settings

TS_NAMESPACES = (SDK / "typescript" / "dist" / "core.js").as_uri()   # every namespace class
#: Operations with a body that no namespace sends, each with what covers its body instead.
NOT_A_NAMESPACE = {"check.run": "sent by the client's own check(), not a namespace: its tool, args, cwd and agent are "
                                "held by test_blackbox_sdk_conformance (both clients, both engines)"}
#: Fields a method leaves out on purpose: operation -> {field: why}. Empty: every field is sent.
LEFT_OUT: dict[str, dict[str, str]] = {}


def _contract():
    engine = load_blackbox("engine")
    return engine.models, [route for route in engine.contract.ROUTES
                           if route.request and not route.internal and route.request in engine.models.MODELS]


#: The two passes: every field set to a truthy value, then to its falsy one (False, 0, "", [] and {}: review, Low — a
#: client that drops an explicit false or zero would pass a truthy-only guard).
SAMPLES = ("truthy", "falsy")
_NO_DEFAULT = object()


def _value(fact: Any, models: Any, falsy: bool) -> Any:
    if fact.kind == "record":
        one: Any = _sample(fact.inner, models, falsy)
    elif fact.kind in ("object", "map"):
        one = {} if falsy else {"k": "v"}
    elif fact.choices:
        one = fact.choices[0]   # a field that takes only some words has no falsy value
    else:
        one = ({"str": "", "int": 0, "float": 0.0, "bool": False} if falsy
               else {"str": f"{fact.name}-1", "int": 7, "float": 2.5, "bool": True})[fact.kind]
    if fact.many:
        return [] if falsy else [one]
    return one


def _sample(record: type, models: Any, falsy: bool = False) -> dict[str, Any]:
    """Every field of *record* set, each to a value of its type (a choice it takes, when it takes only some); *falsy*:
    each to its falsy value."""
    return {fact.name: _value(fact, models, falsy) for fact in models.fields_of(record)}


def _default(fact: Any) -> Any:
    """What the engine reads when the field is left out (:data:`_NO_DEFAULT`: it is required)."""
    if fact.required:
        return _NO_DEFAULT
    if fact.default is None and not fact.optional and (fact.many or fact.kind in ("object", "map")):
        return {} if fact.kind in ("object", "map") and not fact.many else ()   # a default_factory: an empty one
    return fact.default


def _same(value: Any, default: Any) -> bool:
    if isinstance(value, (list, tuple)) and isinstance(default, (list, tuple)):
        return list(value) == list(default)
    return default is not _NO_DEFAULT and value == default and type(value) is type(default)


def _missing(body: Any, record: type, models: Any, where: str = "", sample: Any = None) -> list[str]:
    """The fields of *record* (and of its nested records) *body* does not carry. With the *sample* that was sent, a
    field may be left out only when its value is the record's own default: leaving it out then means the same."""
    if not isinstance(body, dict):
        return [where or "(the body)"]
    gone = []
    for fact in models.fields_of(record):
        name = where + fact.name
        if body.get(fact.name) is None:
            if sample is None or not _same(sample.get(fact.name), _default(fact)):
                gone.append(name)
        elif fact.kind == "record":
            items = body[fact.name] if fact.many else [body[fact.name]]
            given = (sample or {}).get(fact.name)
            for index, item in enumerate(items):
                inner = (given[index] if fact.many and isinstance(given, list) and index < len(given)
                         else given if not fact.many else None)
                gone += _missing(item, fact.inner, models, name + ".", inner if isinstance(inner, dict) else None)
    return gone


# -- the Python client --------------------------------------------------------------------------------------------

class _Recording:
    """A connection that keeps every body sent and answers 200 with an empty body (a decode error after is ignored)."""

    options = types.SimpleNamespace(timeout=5.0)

    def __init__(self):
        self.bodies: list[Any] = []

    def request(self, method, path, query=None, body=None, **_options):
        self.bodies.append(body)
        return types.SimpleNamespace(status=200, body={}, replayed=False)


def _pairs(rows: list[dict]) -> dict[str, list[str]]:
    return {row["key"]: row["values"] for row in rows}


#: operation -> how to call the Python method with *f* (the record's fields, every one set) on connection *c*.
PY_CALLS: dict[str, Callable[[Any, dict], Any]] = {
    "approvals.answer": lambda c, f: Approvals(c).answer("a-1", approve=f["approve"], proof=f["proof"]),
    "approvals.pair": lambda c, f: Approvals(c).pair(f["key"], proof=f["proof"]),
    "permissions.set": lambda c, f: Permissions(c).set(f["capability"], f["mode"], agents=tuple(f["agents"]),
                                                       project=f["project"], ports=tuple(f["ports"])),
    "permissions.clear": lambda c, f: Permissions(c).clear(permission=f["permission"], agent=f["agent"], project=f["project"],
                                                           target=f["target"], row=f["row"]),
    "permissions.folders_set": lambda c, f: Permissions(c).set_folder(f["path"], f["access"], agent=f["agent"],
                                                                      project=f["project"]),
    "permissions.folders_clear": lambda c, f: Permissions(c).clear_folder(path=f["path"], agent=f["agent"],
                                                                          project=f["project"], row=f["row"]),
    "permissions.open_place_accept": lambda c, f: Permissions(c).accept_open_place(path=f["path"], row=f["row"]),
    "permissions.open_place_clear": lambda c, f: Permissions(c).clear_open_place(path=f["path"], row=f["row"]),
    "permissions.stop_for_restart": lambda c, f: namespaces.Sessions(c).stop_for_restart(f["instance"]),
    "permissions.request": lambda c, f: namespaces.AgentAsks(c).request(f["capability"], what=f["what"],
                                                                              reason=f["reason"]),
    "permissions.answer": lambda c, f: namespaces.Asks(c).answer("ask-1", f["answer"], project=f["project"]),
    "agents.set_hooks": lambda c, f: namespaces.Agents(c).set_hooks("claude-code", on=f["on"]),
    "agents.protect": lambda c, f: namespaces.Agents(c).protect("claude-code", on=f["on"]),
    "shields.change_addition": lambda c, f: namespaces.Shields(c).change_addition("file-shield", f["name"], f["body"]),
    "shields.network.ssh_settings": lambda c, f: NetworkShield(c).ssh.set(
        level=f["level"], remove_unreadable=f["remove_unreadable"]),
    "shields.network.approve_key": lambda c, f: NetworkShield(c).ssh.approve(f["fingerprint"], users=f["users"],
                                                                             label=f["label"]),
    "shields.network.unapprove_key": lambda c, f: NetworkShield(c).ssh.unapprove(f["fingerprint"]),
    "shields.network.remove_key": lambda c, f: NetworkShield(c).ssh.remove(f["user"], f["fingerprint"]),
    "shields.network.freeze_machine": lambda c, f: NetworkShield(c).freeze.start(
        reason=f["reason"], auto_release_seconds=f["auto_release_seconds"]),
    # two methods send it: the organisation's code, and its signed release (together every field)
    "shields.network.unfreeze": lambda c, f: (NetworkShield(c).freeze.lift(release_code=f["release_code"]),
                                              NetworkShield(c).freeze.lift_signed(
                                                  f["signature_hex"], command_id=f["command_id"],
                                                  expires_at=f["expires_at"], machine_id=f["machine_id"])),
    "shields.network.accept_list_size": lambda c, f: NetworkShield(c).accept_list_size(f["list"]),
    "shields.network.remote_settings": lambda c, f: NetworkShield(c).remote.set(
        lock=f["lock"], auto_block=f["brute_force_enabled"], failures=f["brute_force_failures"],
        window_minutes=f["brute_force_window_minutes"], block_minutes=f["brute_force_block_minutes"]),
    "shields.network.posture_fix": lambda c, f: NetworkShield(c).posture.fix(f["fix"], apply=f["apply"]),
    "shields.network.tamper_guard": lambda c, f: NetworkShield(c).posture.set_tamper_guard(on=f["on"]),
    "shields.network.end_session": lambda c, f: NetworkShield(c).remote.end_session(f["session_id"]),
    "shields.network.block_address": lambda c, f: NetworkShield(c).remote.block(f["ip"], minutes=f["minutes"]),
    "shields.network.unblock": lambda c, f: NetworkShield(c).remote.unblock(f["ip"]),
    "shields.files.protect": lambda c, f: namespaces.FileShield(c).add(f["path"]),
    "shields.files.unprotect": lambda c, f: namespaces.FileShield(c).remove(f["path"]),
    "shields.files.open": lambda c, f: namespaces.FileShield(c).sandbox.open(f["app"]),
    "protection.set": lambda c, f: namespaces.Protection(c).set(stopped=f["stopped"]),
    "shields.update_settings": lambda c, f: namespaces.Shields(c).set_settings(
        "file-shield", enabled=f["enabled"], values=_pairs(f["values"]), remove_unreadable=_pairs(f["remove_unreadable"])),
    "settings.update": lambda c, f: Settings(c).set(
        **{name: value for name, value in f.items() if name not in ("notifications", "categories")},
        notifications=client_models.NotificationPolicyChange.from_json(f["notifications"]),
        categories=[client_models.CategoryChange.from_json(each) for each in f["categories"]]),
    "notifications.lease": lambda c, f: Notifications(c).lease(f["holder"], f["seconds"]),
    "notifications.delivered": lambda c, f: Notifications(c).mark_delivered(f["seq"]),
}


def _sent(call: Callable[[Any, dict], Any], fields: dict) -> list[Any]:
    """The bodies *call* sent. An error AFTER a body was sent is the empty answer not decoding (ignored); an error
    before any was sent means the method can not be called with these fields (a parameter it does not take): that is
    the finding, said as the method says it."""
    connection = _Recording()
    try:
        call(connection, fields)
    except Exception as failed:
        if not connection.bodies:
            pytest.fail(f"the method can not send every field: {type(failed).__name__}: {failed}")
    return connection.bodies


def _merged(bodies: list[Any]) -> dict:
    """The fields the bodies sent carry together (a field set in any of them)."""
    merged: dict = {}
    for body in bodies:
        if isinstance(body, dict):
            merged.update({name: value for name, value in body.items() if value is not None})
    return merged


def test_every_python_method_with_a_body_is_in_the_table():
    _models, routes = _contract()
    assert set(PY_CALLS) | set(NOT_A_NAMESPACE) == {route.operation for route in routes}


@pytest.mark.parametrize("sample", SAMPLES)
@pytest.mark.parametrize("operation", sorted(PY_CALLS))
def test_the_python_client_sends_every_field_of_the_request_record(operation, sample):
    models, routes = _contract()
    record = models.MODELS[next(route.request for route in routes if route.operation == operation)]
    fields = _sample(record, models, sample == "falsy")
    body = _merged(_sent(PY_CALLS[operation], fields))
    missing = [name for name in _missing(body, record, models, sample=fields) if name not in LEFT_OUT.get(operation, {})]
    assert not missing, f"{operation} drops {missing} ({sample} values)"


# -- the TypeScript client ----------------------------------------------------------------------------------------

#: operation -> the TypeScript call, with `f` the record's fields (every one set) and the namespace classes in scope.
TS_CALLS = {
    "approvals.answer": "new Approvals(c).answer('a-1', { approve: f.approve, proof: f.proof })",
    "approvals.pair": "new Approvals(c).pair(f.key, { proof: f.proof })",
    "permissions.set": "new Permissions(c).set(f.capability, f.mode, { agents: f.agents, project: f.project, ports: f.ports })",
    "permissions.clear": "new Permissions(c).clear({ permission: f.permission, agent: f.agent, project: f.project, target: f.target, row: f.row })",
    "permissions.folders_set": "new Permissions(c).setFolder(f.path, f.access, { agent: f.agent, project: f.project })",
    "permissions.folders_clear": "new Permissions(c).clearFolder({ path: f.path, agent: f.agent, project: f.project, row: f.row })",
    "permissions.open_place_accept": "new Permissions(c).acceptOpenPlace({ path: f.path, row: f.row })",
    "permissions.open_place_clear": "new Permissions(c).clearOpenPlace({ path: f.path, row: f.row })",
    "permissions.stop_for_restart": "new Sessions(c).stopForRestart(f.instance)",
    "permissions.request": "new AgentAsks(c).request(f.capability, { what: f.what, reason: f.reason })",
    "permissions.answer": "new Asks(c).answer('ask-1', f.answer, { project: f.project })",
    "agents.set_hooks": "new Agents(c).setHooks('claude-code', { on: f.on })",
    "agents.protect": "new Agents(c).protect('claude-code', { on: f.on })",
    "shields.change_addition": "new Shields(c).changeAddition('file-shield', f.name, f.body)",
    "shields.network.ssh_settings": "new NetworkShield(c).ssh.set({ level: f.level, removeUnreadable: f.remove_unreadable })",
    "shields.network.approve_key": "new NetworkShield(c).ssh.approve(f.fingerprint, { users: f.users, label: f.label })",
    "shields.network.unapprove_key": "new NetworkShield(c).ssh.unapprove(f.fingerprint)",
    "shields.network.remove_key": "new NetworkShield(c).ssh.remove(f.user, f.fingerprint)",
    "shields.network.freeze_machine": "new NetworkShield(c).freeze.start({ reason: f.reason, autoReleaseSeconds: f.auto_release_seconds })",
    "shields.network.unfreeze": "(async () => { await new NetworkShield(c).freeze.lift({ releaseCode: f.release_code }).catch(() => {}); return new NetworkShield(c).freeze.liftSigned(f.signature_hex, { commandId: f.command_id, expiresAt: f.expires_at, machineId: f.machine_id }); })()",
    "shields.network.accept_list_size": "new NetworkShield(c).acceptListSize(f.list)",
    "shields.network.remote_settings": "new NetworkShield(c).remote.set({ lock: f.lock, autoBlock: f.brute_force_enabled, failures: f.brute_force_failures, windowMinutes: f.brute_force_window_minutes, blockMinutes: f.brute_force_block_minutes })",
    "shields.network.posture_fix": "new NetworkShield(c).posture.fix(f.fix, { apply: f.apply })",
    "shields.network.tamper_guard": "new NetworkShield(c).posture.setTamperGuard({ on: f.on })",
    "shields.network.end_session": "new NetworkShield(c).remote.endSession(f.session_id)",
    "shields.network.block_address": "new NetworkShield(c).remote.block(f.ip, { minutes: f.minutes })",
    "shields.network.unblock": "new NetworkShield(c).remote.unblock(f.ip)",
    "shields.files.protect": "new FileShield(c).add(f.path)",
    "shields.files.unprotect": "new FileShield(c).remove(f.path)",
    "shields.files.open": "new FileShield(c).sandbox.open(f.app)",
    "protection.set": "new Protection(c).set({ stopped: f.stopped })",
    "shields.update_settings": "new Shields(c).setSettings('file-shield', { enabled: f.enabled, values: Object.fromEntries(f.values.map((r) => [r.key, r.values])), removeUnreadable: Object.fromEntries(f.remove_unreadable.map((r) => [r.key, r.values])) })",
    "settings.update": "new Settings(c).set(Object.fromEntries(Object.entries(f).map(([k, v]) => [k.replace(/_([a-z])/g, (_, l) => l.toUpperCase()), v])))",
    "notifications.lease": "new Notifications(c).lease(f.holder, f.seconds)",
    "notifications.delivered": "new Notifications(c).markDelivered(f.seq)",
}


def test_every_typescript_method_with_a_body_is_in_the_table():
    _models, routes = _contract()
    assert set(TS_CALLS) | set(NOT_A_NAMESPACE) == {route.operation for route in routes}


@pytest.mark.parametrize("sample", SAMPLES)
def test_the_typescript_client_sends_every_field_of_the_request_record(sample):
    node = node_check()
    models, routes = _contract()
    records = {route.operation: models.MODELS[route.request] for route in routes if route.operation in TS_CALLS}
    samples = {operation: _sample(record, models, sample == "falsy") for operation, record in records.items()}
    calls = ",\n".join(f"  {json.dumps(operation)}: async (c, f) => {code}" for operation, code in TS_CALLS.items())
    script = f"""
      const {{ AgentAsks, Agents, Approvals, Asks, FileShield, NetworkShield, Notifications, Permissions, Protection,
              Sessions, Settings, Shields }} = await import({json.dumps(TS_NAMESPACES)});
      const samples = {json.dumps(samples)};
      const calls = {{\n{calls}\n}};
      const sent = {{}};
      for (const [operation, call] of Object.entries(calls)) {{
        const bodies = [];
        const c = {{ options: {{ timeoutMs: 5000 }},
                     request: async (method, path, options = {{}}) => {{ bodies.push(options.body ?? null);
                       return {{ status: 200, body: {{}}, requestId: "r" }}; }} }};
        try {{ await call(c, samples[operation]); }} catch (failed) {{
          // after a body was sent: the empty answer not decoding (ignored); before: the method could not send it
          if (!bodies.length) bodies.push({{ "could not send": String(failed) }});
        }}
        sent[operation] = bodies;
      }}
      console.log(JSON.stringify(sent));
    """
    done = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    sent = json.loads(done.stdout)
    dropped = {}
    for operation, record in records.items():
        missing = [name for name in _missing(_merged(sent[operation]), record, models, sample=samples[operation])
                   if name not in LEFT_OUT.get(operation, {})]
        if missing:
            dropped[operation] = missing
    assert not dropped, f"the TypeScript client drops ({sample} values): {dropped}"
