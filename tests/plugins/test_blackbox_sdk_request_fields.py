"""Both clients send every field of a change's request record, and give a long-poll read its wait on top of their own
request timeout (the companion app's Permissions and Agents screens on v1).

Contracts, on a connection that records what each call sends:

* ``permissions.set`` sends ``ports`` (``PermissionChange.ports``: the ports a local-ports permission opens);
  ``permissions.open_place_accept`` can name an unreadable stored ``row`` (``OpenPlaceChange.row``), as its clear can;
  the Python client's ``settings.update`` sends ``auto_attach``, ``record_prompt_text`` and ``history_days``
  (``SettingsChange``; the TypeScript client passes the whole record);
* a read that waits (``agents.instances``, ``notifications.feed``: a ``wait`` in its query) is sent with a timeout of
  that wait plus the client's own, as the event stream's read already is; one that does not wait keeps the client's;
* every long-poll read (each route the contract gives a ``wait`` parameter) takes that option as ``wait`` in both
  clients, never another spelling (the TypeScript ``notifications.feed`` took ``waitSeconds``: review finding
  TypeScript MUST 9).
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path

import pytest
from _node_check import node

from plugins.blackbox.engine import contract

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import namespaces
from blackbox._namespaces.notifications import Notifications
from blackbox._namespaces.permissions import Permissions
from blackbox._namespaces.settings import Settings

TS_NAMESPACES = (SDK / "typescript" / "dist" / "core.js").as_uri()
CLIENT_TIMEOUT = 5.0


class _Recording:
    """A connection that answers 200 with *body* and keeps (method, path, query, body, timeout) of each call."""

    def __init__(self, body=None):
        self.sent, self.body = [], body if body is not None else {}
        self.options = types.SimpleNamespace(timeout=CLIENT_TIMEOUT)

    def request(self, method, path, query=None, body=None, timeout=None, **_options):
        self.sent.append((method, path, query or {}, body, timeout))
        return types.SimpleNamespace(status=200, body=self.body, replayed=False)


def test_the_python_client_sends_every_field_of_the_changes_the_screens_make():
    page = _Recording({"items": [], "next_cursor": None})
    Permissions(page).set("local-ports", "allow", agents=("codex",), ports=(3000, 5173))
    assert page.sent[-1][3] == {"capability": "local-ports", "mode": "allow", "agents": ["codex"], "project": None,
                                "ports": [3000, 5173]}
    catalogue = _Recording({})
    Permissions(catalogue).accept_open_place(row="r-7")
    assert catalogue.sent[-1][3] == {"path": "", "row": "r-7"}
    settings = _Recording({"mode": "block"})   # a Settings answer carries its required mode
    Settings(settings).set(auto_attach=False, record_prompt_text=True, history_days=30)
    assert settings.sent[-1][3] == {"auto_attach": False, "record_prompt_text": True, "history_days": 30}


def test_the_python_clients_long_poll_reads_wait_on_top_of_its_own_timeout():
    instances = _Recording({"items": [], "next_cursor": None})
    namespaces.Agents(instances).sessions.list(cursor="7", wait=20)
    namespaces.Agents(instances).sessions.list()
    feed = _Recording({})
    Notifications(feed).feed(wait=20)
    assert [call[4] for call in instances.sent] == [20 + CLIENT_TIMEOUT, None]
    assert feed.sent[-1][4] == 20 + CLIENT_TIMEOUT


def test_the_typescript_client_sends_ports_and_row_and_waits_on_top_of_its_own_timeout():
    script = f"""
      const {{ Permissions, Agents, Notifications }} = await import({json.dumps(TS_NAMESPACES)});
      const sent = [];
      const connection = {{ options: {{ timeoutMs: {int(CLIENT_TIMEOUT * 1000)} }},
        request: async (method, path, options = {{}}) => {{
          sent.push([path, options.body ?? null, options.timeoutMs ?? null]);
          return {{ status: 200, body: path.includes("instances") || path.endsWith("/permissions") ? {{ items: [], next_cursor: null }} : {{}}, requestId: "r" }}; }} }};
      await new Permissions(connection).set("local-ports", "allow", {{ agents: ["codex"], ports: [3000, 5173] }});
      await new Permissions(connection).acceptOpenPlace({{ row: "r-7" }});
      await new Agents(connection).sessions.list({{ cursor: "7", wait: 20 }});
      await new Agents(connection).sessions.list();
      await new Notifications(connection).feed({{ wait: 20 }});
      console.log(JSON.stringify(sent));
    """
    sent = json.loads(subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True,
                                     text=True, timeout=60, check=True).stdout)
    (_, permission, _), (_, place, _), (_, _, waited), (_, _, plain), (_, _, fed) = sent
    assert permission == {"capability": "local-ports", "mode": "allow", "agents": ["codex"], "project": None,
                          "ports": [3000, 5173]}
    assert place == {"row": "r-7"}
    assert (waited, plain, fed) == (25000, None, 25000)


# -- what is NOT sent (review, Low) ---------------------------------------------------------------------------------

def test_the_python_client_leaves_an_omitted_ports_out_and_keeps_its_timeout_without_a_wait():
    page = _Recording({"items": [], "next_cursor": None})
    Permissions(page).set("network", "block", agents=("codex",))
    assert "ports" not in page.sent[-1][3]   # an older engine reads the body it always had
    instances = _Recording({"items": [], "next_cursor": None})
    namespaces.Agents(instances).sessions.list(cursor="7", wait=0)
    namespaces.Agents(instances).sessions.list(cursor="7")
    feed = _Recording({})
    Notifications(feed).feed(wait=0)
    Notifications(feed).feed()
    assert [call[4] for call in instances.sent + feed.sent] == [None, None, None, None]   # the client's own timeout


def test_the_typescript_client_leaves_an_omitted_ports_out_keeps_its_timeout_and_sends_a_plain_path():
    script = f"""
      const {{ Permissions, Agents, Notifications }} = await import({json.dumps(TS_NAMESPACES)});
      const sent = [];
      const connection = {{ options: {{ timeoutMs: {int(CLIENT_TIMEOUT * 1000)} }},
        request: async (method, path, options = {{}}) => {{
          sent.push([path, options.body ?? null, options.timeoutMs ?? null]);
          return {{ status: 200, body: path.includes("instances") || path.endsWith("/permissions") ? {{ items: [], next_cursor: null }} : {{}}, requestId: "r" }}; }} }};
      await new Permissions(connection).set("network", "block", {{ agents: ["codex"] }});
      await new Permissions(connection).acceptOpenPlace({{ path: "~/Shared" }});
      await new Agents(connection).sessions.list({{ cursor: "7", wait: 0 }});
      await new Agents(connection).sessions.list({{ cursor: "7" }});
      await new Notifications(connection).feed({{ wait: 0 }});
      await new Notifications(connection).feed();
      console.log(JSON.stringify(sent));
    """
    sent = json.loads(subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True,
                                     text=True, timeout=60, check=True).stdout)
    (_, permission, _), (_, place, _), *reads = sent
    assert "ports" not in permission
    assert place == {"path": "~/Shared"}
    assert [timeout for _path, _body, timeout in reads] == [None, None, None, None]


# -- one spelling for a long-poll's wait (review, TypeScript MUST 9) --------------------------------------------------

#: How the TypeScript client asks each long-poll operation to wait 20 seconds, with `wait` as Python spells it.
TS_LONG_POLLS = {
    "events.read": ('Events', "events.js", "read({ cursor: '7', wait: 20 })"),
    "agents.instances": ('AgentSessions', "agent_namespaces.js", "list({ cursor: '7', wait: 20 })"),
    "notifications.feed": ('Notifications', "namespaces.js", "feed({ wait: 20 })"),
}


def test_every_long_poll_in_the_contract_has_a_typescript_call_here():
    long_polls = {route.operation for route in contract.ROUTES if any(param.name == "wait" for param in route.params)}
    assert long_polls == set(TS_LONG_POLLS)


@pytest.mark.parametrize("operation", sorted(TS_LONG_POLLS))
def test_every_typescript_long_poll_takes_its_wait_as_wait(operation):
    name, module, call = TS_LONG_POLLS[operation]
    script = f"""
      const {{ {name} }} = await import({json.dumps((SDK / "typescript" / "dist" / module).as_uri())});
      const sent = [];
      const connection = {{ options: {{ timeoutMs: {int(CLIENT_TIMEOUT * 1000)} }},
        request: async (method, path, options = {{}}) => {{
          sent.push([options.query ?? null, options.timeoutMs ?? null]);
          return {{ status: 200, body: {{ items: [], next_cursor: null }}, requestId: "r" }}; }} }};
      await new {name}(connection).{call};
      console.log(JSON.stringify(sent));
    """
    sent = json.loads(subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True,
                                     text=True, timeout=60, check=True).stdout)
    [(query, timeout)] = sent
    assert str((query or {}).get("wait")) in {"20", "20.0"}, query
    assert timeout == 20_000 + int(CLIENT_TIMEOUT * 1000)
