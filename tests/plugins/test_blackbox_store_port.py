"""The node's store is only on a port from the kernel's one list, and only the node's own start reaches it.

``sync.store_port`` gives the node a preload that moves the store's port and lets the node's ``fetch``
reach it there. Other clients that follow the fetch standard, as web browsers do, do not open these
ports; Node's own ``fetch`` without the preload is such a client and stands in for them here.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox.sync import managed_node

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")

#: A stand-in DKG CLI with dkg's own process names. ``start`` runs ``daemon-worker``, which runs a
#: stand-in store on the port the config names, and writes to it and reads from it with ``fetch``, as
#: the node does. Then a process with none of the node's options asks the same port.
FAKE_DKG = r"""
const http = require('node:http'), fs = require('node:fs'), path = require('node:path');
const { execFile, spawnSync } = require('node:child_process');
const home = process.env.DKG_HOME, command = process.argv[2];
if (command === 'start') process.exit(spawnSync(process.execPath, [__filename, 'daemon-worker'], { stdio: 'inherit' }).status);
if (command !== 'daemon-worker') process.exit(0);
const port = JSON.parse(fs.readFileSync(path.join(home, 'config.json'))).store.options?.port ?? 7878;
const reachedBy = [];
const store = http.createServer((request, response) => {
  reachedBy.push(request.headers['x-who']);
  response.end('rows');
});
const OTHER = `fetch('http://127.0.0.1:${port}/', { headers: { 'x-who': 'other' } }).finally(() => process.exit(0));`;
store.listen(port, () => (async () => {
  const at = 'http://127.0.0.1:' + port;
  let read = '';
  try {
    read = await (await fetch(at + '/query', { method: 'POST', body: 'SELECT', headers: { 'x-who': 'node' } })).text();
  } catch (error) { read = String(error.cause?.message ?? error.message); }
  const { NODE_OPTIONS, ...plain } = process.env;
  await new Promise((done) => { execFile(process.execPath, ['-e', OTHER], { env: plain }, done); });
  fs.writeFileSync(path.join(home, 'seen.json'), JSON.stringify({ port, reachedBy, read, options: NODE_OPTIONS ?? '' }));
  process.exit(0);
})());
"""


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _home(tmp_path: Path, port: int | None, backend: str = "oxigraph-server", name: str = "dkg") -> Path:
    home = tmp_path / name
    home.mkdir()
    options = {"location": str(home / "data"), **({"port": port} if port is not None else {})}
    (home / "config.json").write_text(json.dumps({"name": "n", "store": {"backend": backend, "options": options}}),
                                      encoding="utf-8")
    return home


def _config(home: Path) -> dict:
    return json.loads((home / "config.json").read_text(encoding="utf-8"))


def _port(home: Path) -> int:
    return _config(home)["store"]["options"]["port"]


def _cfg(home: Path, command: Path | str = "dkg") -> SimpleNamespace:
    return SimpleNamespace(dkg_home=str(home), dkg_bin=str(command), context_graph_id="g", graph_peer_id="",
                           snapshot_sync=None)


@pytest.fixture
def restart(tmp_path, monkeypatch):
    """Restart a node the way Blackbox does, with the stand-in CLI; returns what the store saw."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    script = tmp_path / "dkg.cjs"
    script.write_text(FAKE_DKG, encoding="utf-8")
    command = tmp_path / "dkg-bin"
    command.write_text(f'#!/bin/sh\nexec "{NODE}" "{script}" "$@"\n', encoding="utf-8")
    command.chmod(0o755)
    monkeypatch.setattr(managed_node, "_daemon_pid", lambda _cfg: None)
    monkeypatch.setattr(managed_node, "_managed_dkg_node_executable", lambda _cfg: None)
    monkeypatch.setattr(managed_node.node_service, "registered", lambda _cfg: None)
    monkeypatch.setattr(managed_node, "_stop_managed_dkg", lambda *_args: None)
    monkeypatch.setattr(managed_node, "_wait_for_managed_dkg_ready", lambda *_args: None)

    def run(home: Path) -> dict:
        managed_node._restart_managed_dkg(_cfg(home, command))
        return json.loads((home / "seen.json").read_text(encoding="utf-8"))
    return run


# ------------------------------------------------ who reaches the store

@needs_node
def test_only_the_node_reaches_its_store(restart, tmp_path):
    seen = restart(_home(tmp_path, _free_port()))
    assert seen["reachedBy"] == ["node"], "a client that follows the fetch standard reached the store"
    assert seen["read"] == "rows", "the node can not read its own store"
    assert "--max-old-space-size" in seen["options"] and "--require" not in seen["options"], \
        "the store's process passes the preload on to its children, or lost its own options"


@needs_node
def test_a_node_home_with_a_space_in_its_path_works_too(restart, tmp_path):
    seen = restart(_home(tmp_path, _free_port(), name="a home with spaces"))
    assert seen["reachedBy"] == ["node"] and "--require" not in seen["options"]


# ------------------------------------------------ the preload, process by process

def _node(home: Path, node_options: str, *arguments: str, code: str = "console.log('started')") -> subprocess.CompletedProcess:
    script = home / "cli.js"
    script.write_text(code, encoding="utf-8")
    return subprocess.run([str(NODE), str(script), *arguments], env={"PATH": "/usr/bin:/bin", "NODE_OPTIONS": node_options},
                          capture_output=True, text=True, timeout=60, check=False)


@needs_node
@pytest.mark.parametrize("command", ["daemon-worker", "daemon-foreground-worker"])
@pytest.mark.parametrize("port", [7879, None, "10080"], ids=["ordinary", "the node's default", "not a number the node reads"])
def test_every_start_puts_the_store_back_on_a_listed_port(tmp_path, command, port):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, port)
    assert _node(home, store_port.prepare(home), command).stdout == "started\n"
    assert store_port.state(home) == store_port.LISTED


@needs_node
@pytest.mark.parametrize("command", ["start", "stop", "status", "daemon-supervisor"])
def test_a_command_that_does_not_run_the_store_changes_nothing(tmp_path, command):
    """`dkg start` beside a running node ends with "already running": the config must not move under it."""
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    same = "console.log(fetch.toString().includes('native') || !fetch.toString().includes('pathInStore'))"
    assert _node(home, store_port.prepare(home), command, code=same).stdout == "true\n"
    assert _port(home) == 7879


@needs_node
def test_only_the_port_in_the_config_changes(tmp_path):
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    before = _config(home)
    (home / "config.json").chmod(0o600)
    options = store_port.prepare(home)
    _node(home, options, "daemon-worker")
    after = _config(home)
    assert after["store"]["options"].pop("port") in BROWSER_BLOCKED_PORTS
    del before["store"]["options"]["port"]
    assert after == before, "the data folder and every other setting stay"
    assert (home / "config.json").stat().st_mode & 0o777 == 0o600
    stamp = (home / "config.json").stat().st_mtime_ns
    _node(home, options, "daemon-worker")
    assert (home / "config.json").stat().st_mtime_ns == stamp, "a second start moves nothing"
    assert sorted(path.name for path in home.iterdir()) == ["blackbox-store-port.cjs", "cli.js", "config.json"]


@needs_node
def test_a_taken_port_is_skipped_and_with_none_free_the_node_does_not_start(tmp_path, monkeypatch):
    from plugins.blackbox.sync.store_port import port as module
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        busy, free = taken.getsockname()[1], _free_port()
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (busy, free))
        home = _home(tmp_path, 7879)
        _node(home, module.prepare(home), "daemon-worker")
        assert _port(home) == free
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (busy,))
        other = _home(tmp_path, 7879, name="other")
        refused = _node(other, module.prepare(other), "daemon-worker")
    assert refused.returncode == 78 and "started" not in refused.stdout and "not started" in refused.stderr
    assert _port(other) == 7879


@needs_node
def test_a_listed_port_another_program_took_is_left_for_the_next_one(tmp_path, monkeypatch):
    """The config already names a listed port, and the node was down while something else took it."""
    from plugins.blackbox.sync.store_port import port as module
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        busy, free = taken.getsockname()[1], _free_port()
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (busy, free))
        home = _home(tmp_path, busy)
        assert _node(home, module.prepare(home), "daemon-worker").stdout == "started\n"
    assert _port(home) == free


@needs_node
def test_the_nodes_own_store_left_from_its_last_run_keeps_its_port(tmp_path, monkeypatch):
    """DKG stops such a store itself; moving would leave it running beside a second one on the same data."""
    from plugins.blackbox.sync.store_port import port as module
    port = _free_port()
    monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (port, _free_port()))
    home = _home(tmp_path, port)
    stand_in = ("import socket, sys; s = socket.socket(); s.bind(('127.0.0.1', int(sys.argv[-1].split(':')[1]))); s.listen(); "
                "print('up', flush=True); sys.stdin.read()")
    command = [sys.executable, "-c", stand_in, "serve", "--location", str(home / "data"), "--bind", f"127.0.0.1:{port}"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as store:
        assert store.stdout.readline() == "up\n"
        assert _node(home, module.prepare(home), "daemon-worker").stdout == "started\n"
        store.communicate("")
    assert _port(home) == port


#: Wraps Node's global fetch dispatcher the way DKG's HTTP hardening does after the preload loaded:
#: its own ``compose`` (on Node 22 a ComposedDispatcher, no Agent) or a plain class that is no Agent.
WRAP_GLOBAL_DISPATCHER = r"""
void new Request('http://127.0.0.1/');
class Hardened { constructor(inner) { this.inner = inner; } dispatch(options, handler) { return this.inner.dispatch(options, handler); } }
for (const name of ['undici.globalDispatcher.2', 'undici.globalDispatcher.1']) {
  const inner = globalThis[Symbol.for(name)];
  if (inner) globalThis[Symbol.for(name)] = process.env.WRAP === 'compose' ? inner.compose((dispatch) => dispatch) : new Hardened(inner);
}
"""

#: The node's readiness ASK, after the wrap: a stand-in store on *port* answers through the preload.
ASK_AFTER_THE_WRAP = WRAP_GLOBAL_DISPATCHER + r"""
const server = require('node:http').createServer((_q, r) => r.end('{"boolean":true}'));
server.listen(PORT, '127.0.0.1', () => fetch('http://127.0.0.1:PORT/query', { method: 'POST', body: 'ASK { ?s ?p ?o }' })
  .then((r) => r.text(), (e) => `FAILED ${e.cause?.message ?? e.message}`).then((t) => { console.log(t); server.close(); }));
"""


@needs_node
@pytest.mark.parametrize("wrap", ["compose", "class"], ids=["the dispatcher's own compose", "a class that is no Agent"])
def test_the_node_reaches_its_store_after_it_wraps_the_global_dispatcher(tmp_path, monkeypatch, wrap):
    """BB-LINUX-PENDING-fd1749: DKG 10.1.2 wraps Node's global dispatcher before its first store request;
    on Node 22 the wrap is no Agent, and a store connection built only then failed every readiness ASK."""
    from plugins.blackbox.sync.store_port import port as module
    port = _free_port()
    monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (port,))
    home = _home(tmp_path, port)
    code = ASK_AFTER_THE_WRAP.replace("PORT", str(port)).replace("process.env.WRAP", repr(wrap))
    assert _node(home, module.prepare(home), "daemon-worker", code=code).stdout == '{"boolean":true}\n'


@needs_node
def test_a_preload_that_can_not_build_its_store_connection_keeps_the_node_from_starting(tmp_path, monkeypatch):
    """Where the preload cannot do its part the node does not start, and says why: never a silent readiness wait."""
    from plugins.blackbox.sync.store_port import port as module
    port = _free_port()
    monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (port,))
    home = _home(tmp_path, port)
    wrap_first = home / "wrap-first.js"
    wrap_first.write_text(WRAP_GLOBAL_DISPATCHER.replace("process.env.WRAP", "'class'"), encoding="utf-8")
    refused = _node(home, f"--require={wrap_first} {module.prepare(home)}", "daemon-worker")
    assert refused.returncode == 78 and "started" not in refused.stdout
    assert "not started" in refused.stderr and "cannot reach the store's port" in refused.stderr


@needs_node
def test_a_config_that_can_not_be_read_keeps_the_node_from_starting(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    options = store_port.prepare(home)
    (home / "config.json").write_text("{not json", encoding="utf-8")
    assert _node(home, options, "daemon-worker").returncode == 78


@needs_node
def test_a_store_the_node_does_not_run_is_left_alone(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, None, backend="sparql-http")
    text = (home / "config.json").read_text(encoding="utf-8")
    assert _node(home, store_port.prepare(home), "daemon-worker").stdout == "started\n"
    assert (home / "config.json").read_text(encoding="utf-8") == text


@needs_node
def test_without_the_preload_the_node_can_not_reach_its_store(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    _node(home, store_port.prepare(home), "daemon-worker")
    ask = f"fetch('http://127.0.0.1:{_port(home)}/query').catch(e => console.log(e.cause.message))"
    assert _node(home, "", "daemon-worker", code=ask).stdout == "bad port\n"


@needs_node
def test_the_preload_opens_the_one_port_and_no_other(tmp_path):
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, BROWSER_BLOCKED_PORTS[0])
    code = ("const at = ['http://127.0.0.1:PORT/', 'http://localhost:PORT/', 'https://127.0.0.1:PORT/', 'http://127.0.0.1:OTHER/'];"
            "Promise.all(at.map(u => fetch(u).catch(e => e.cause.code ?? e.cause.message))).then(r => console.log(JSON.stringify(r)))")
    code = code.replace("PORT", str(BROWSER_BLOCKED_PORTS[0])).replace("OTHER", str(BROWSER_BLOCKED_PORTS[1]))
    # The first is let through to a store that is down. The node restarts its store on this very error.
    assert json.loads(_node(home, store_port.prepare(home), "daemon-worker", code=code).stdout) == \
        ["ECONNREFUSED", "bad port", "bad port", "bad port"]


@needs_node
def test_every_port_on_the_list_is_one_fetch_refuses():
    """Goes red when a port leaves the fetch standard's list, as this Node.js carries it."""
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS
    code = ("Promise.all(process.argv.slice(1).map(p => fetch('http://127.0.0.1:'+p).then(() => 'open', "
            "e => e.cause.message))).then(r => console.log(JSON.stringify(r)))")
    answer = subprocess.run([str(NODE), "-e", code, *map(str, BROWSER_BLOCKED_PORTS)], capture_output=True, text=True,
                            timeout=60, check=True)
    assert json.loads(answer.stdout) == ["bad port"] * len(BROWSER_BLOCKED_PORTS)


# ------------------------------------------------ a Blazegraph container, and Windows

def _blazegraph(tmp_path: Path, port: int, *, managed: bool = True, host: str = "127.0.0.1", name: str = "dkg") -> Path:
    home = tmp_path / name
    home.mkdir()
    store = {"backend": "blazegraph", "options": {"url": f"http://{host}:{port}/bigdata/namespace/n/sparql", "managedByDkg": managed}}
    (home / "config.json").write_text(json.dumps({"name": "n", "store": store}), encoding="utf-8")
    return home


@needs_node
@pytest.mark.parametrize("port, reached", [(10080, "ECONNREFUSED"), (6566, "ECONNREFUSED")])
def test_the_node_reaches_a_blazegraph_container_on_a_listed_port_and_moves_nothing(tmp_path, port, reached):
    from plugins.blackbox.sync import store_port
    home = _blazegraph(tmp_path, port)
    text = (home / "config.json").read_text(encoding="utf-8")
    ask = f"fetch('http://127.0.0.1:{port}/').catch(e => console.log(e.cause.code ?? e.cause.message))"
    assert _node(home, store_port.prepare(home), "daemon-worker", code=ask).stdout == f"{reached}\n"
    assert (home / "config.json").read_text(encoding="utf-8") == text


def test_where_the_store_is_for_every_kind_of_store(tmp_path):
    from plugins.blackbox.sync import store_port
    assert store_port.state(_blazegraph(tmp_path, 9999, name="a")) == store_port.ORDINARY
    assert store_port.state(_blazegraph(tmp_path, 10080, name="b")) == store_port.LISTED
    assert store_port.state(_blazegraph(tmp_path, 10080, host="192.0.2.7", name="c")) == store_port.ORDINARY
    assert store_port.state(_blazegraph(tmp_path, 9999, managed=False, name="d")) == store_port.NOT_OURS
    assert store_port.state(_blazegraph(tmp_path, 10080, managed=False, name="f")) == store_port.LISTED
    assert store_port.state(_home(tmp_path, None, backend="sparql-http", name="e")) == store_port.NOT_OURS
    assert store_port.state(tmp_path / "nowhere") == store_port.ORDINARY


def test_status_and_the_dashboard_say_what_is_still_open_and_what_to_do(tmp_path, monkeypatch):
    from plugins.blackbox.kernel.health import store_open
    from plugins.blackbox.sync import store_open as open_for
    from plugins.blackbox.sync.store_port import port as module

    def said(home: Path) -> str:
        return " ".join(part for alarm in store_open.alarms(open_for(_cfg(home))) for part in alarm)
    assert said(_home(tmp_path, 10080, name="listed")) == said(_blazegraph(tmp_path, 10080, managed=False, name="own, listed")) == ""
    assert said(tmp_path / "no node") == ""
    assert "run the newest Blackbox installer once" in said(_home(tmp_path, 7879, name="old"))
    assert "a store you run yourself" in (own := said(_blazegraph(tmp_path, 9999, managed=False, name="own"))) and "10080" in own
    kept = _blazegraph(tmp_path, 9999, name="kept")
    (kept / module.MOVE_RECORD).write_text('{"refused":"volume"}', encoding="utf-8")
    assert "--store oxigraph" in said(kept) and said(kept).startswith("security ")
    (kept / module.MOVE_RECORD).write_text('{"pending":true}', encoding="utf-8")
    assert "every start tries again" in said(kept) and "blackbox-store-move.log" in said(kept)
    monkeypatch.setattr(module, "SUPPORTED", False)
    assert "on Windows the DKG node's store stays on its usual port" in said(_home(tmp_path, 7879, name="windows"))
    assert said(_home(tmp_path, 10080, name="windows, listed")) == ""


@needs_node
@pytest.mark.parametrize("finishes", [True, False])
def test_a_container_move_that_was_cut_short_is_settled_before_the_node_reads_its_config(tmp_path, finishes):
    from plugins.blackbox.sync import store_port
    home = _blazegraph(tmp_path, 9999)
    script = tmp_path / "move.mjs"
    script.write_text("""import fs from 'node:fs'; const [, , mode, home] = process.argv;
        if (mode !== 'finish' || process.env.PATH !== '/where/docker/is') process.exit(1);
        const file = home + '/config.json'; fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('9999', '10080'));""", encoding="utf-8")
    record = {"script": str(script), "path": "/where/docker/is" if finishes else "/elsewhere"}
    (home / "blackbox-store-move.json").write_text(json.dumps(record), encoding="utf-8")
    ask = "fetch('http://127.0.0.1:10080/').catch(e => console.log(e.cause.code ?? e.cause.message))"
    done = _node(home, store_port.prepare(home), "daemon-worker", code=ask)
    if finishes:
        assert done.stdout == "ECONNREFUSED\n", "the node reaches the port the move ended on"
    else:
        assert done.returncode == 78 and done.stdout == "", "the service starts it again later"
        (home / "blackbox-store-move.json").write_text(json.dumps({**record, "script": str(tmp_path / "gone"), "pending": True}), encoding="utf-8")
        assert _node(home, store_port.prepare(home), "daemon-worker", code="console.log('started')").stdout == "started\n", \
            "the old container serves, and Blackbox's script is not there any more"


def test_on_windows_nothing_moves(tmp_path, monkeypatch):
    """Its sign-in task starts the node without the preload, so a moved store would be out of reach."""
    from plugins.blackbox.sync.store_port import port as module
    monkeypatch.setattr(module, "SUPPORTED", False)
    home = _home(tmp_path, 7879)
    assert module.prepare(home, "--max-old-space-size=1") == "--max-old-space-size=1"
    assert [path.name for path in home.iterdir()] == ["config.json"] and _port(home) == 7879


@needs_node
def test_on_windows_the_preload_itself_does_nothing_either(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    options = store_port.prepare(home)
    windows = home / "windows.cjs"
    windows.write_text("Object.defineProperty(process, 'platform', { value: 'win32' });", encoding="utf-8")
    assert _node(home, f"--require={windows} {options}", "daemon-worker").stdout == "started\n"
    assert _port(home) == 7879


# ------------------------------------------------ an update, whole or cut short

@needs_node
def test_an_update_cut_at_any_point_leaves_a_node_that_starts(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    options = store_port.prepare(home)                                      # cut here: the old service, the old config
    assert _node(home, "", "daemon-worker").stdout == "started\n" and _port(home) == 7879
    assert _node(home, options, "daemon-worker").stdout == "started\n"      # the new service: its first start moves the store
    assert store_port.state(home) == store_port.LISTED


def test_the_installer_runs_it_by_path_before_the_plugin_can_be_imported(tmp_path):
    from plugins.blackbox.sync.store_port import port as module

    def run(*arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", module.__file__, *arguments], capture_output=True, text=True,
                              timeout=60, check=False, cwd=tmp_path)
    home = tmp_path / "not there yet"
    done = run("prepare", str(home), "--max-old-space-size=8192")
    assert done.stdout == f'--max-old-space-size=8192 --require="{home / module.PRELOAD_NAME}"\n' and done.returncode == 0
    assert run("prepare", str(home), done.stdout.strip()).stdout == done.stdout, "run again, it adds nothing"
    assert run("check", str(home)).returncode == 1                          # no config: not known to be closed
    assert run("check", str(_home(tmp_path, 7879))).returncode == 1
    assert run("check", str(_home(tmp_path, 10080, name="closed"))).returncode == 0
    assert run("check", str(_home(tmp_path, None, backend="sparql-http", name="other"))).returncode == 3
    assert run("check", str(_blazegraph(tmp_path, 9999, name="container"))).returncode == 1


@pytest.mark.parametrize("port, names_it, said", [
    (7879, False, "is not on its listed port yet"),
    (10080, False, "older Blackbox installer"),     # an older installer rewrote the service after the move
    (10080, True, ""), (7879, True, ""),
])
def test_a_service_without_the_preload_is_said_with_what_to_do(tmp_path, monkeypatch, caplog, port, names_it, said):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, port)
    options = f"--require={home / store_port.PRELOAD_NAME}" if names_it else "--max-old-space-size=1"
    monkeypatch.setattr(managed_node, "_service_environment", lambda _pid: {"NODE_OPTIONS": options})
    managed_node._prepare_store_port_for_service(_cfg(home), 123)
    assert (home / store_port.PRELOAD_NAME).is_file() and _port(home) == port
    assert (said in caplog.text and "installer once" in caplog.text) if said else not caplog.records


def test_a_lookup_follows_the_store_to_its_new_port_before_the_next_refresh(tmp_path, monkeypatch):
    from plugins.blackbox.kernel import store
    from plugins.blackbox.kernel.store import node_config
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    home = _home(tmp_path, 10080)
    monkeypatch.setattr(node_config.config, "dkg_home", lambda: home)
    assert store.current_store_url("http://127.0.0.1:7879/query") == "http://127.0.0.1:10080/query"
    assert store.current_store_url("http://127.0.0.1:10080/query") == "http://127.0.0.1:10080/query"
    assert store.current_store_url("") == ""
    store.write_read_front_record(7980)
    assert store.current_store_url("http://127.0.0.1:7980/query") == "http://127.0.0.1:7980/query", "the front stays the front"
    assert store.current_store_url("http://127.0.0.1:7879/query") == "http://127.0.0.1:7980/query", "saved before there was a front"
    record = tmp_path / store.READ_FRONT_RECORD
    record.chmod(0o666)                      # not believed: the front is still expected
    assert store.current_store_url("http://127.0.0.1:7980/query") == "http://127.0.0.1:7980/query", "never round the front"
    record.unlink()                          # missing, while the install mark says a front is expected
    assert store.current_store_url("http://127.0.0.1:7980/query") == "http://127.0.0.1:7980/query"


# ------------------------------------------------ one list, and every layer follows it

def test_every_layer_closes_whichever_port_the_store_is_on(tmp_path, monkeypatch):
    """Drift guard: the sandbox lists (macOS and Linux), the firewall plan, self-protection and the
    read front's own port check all follow the one kernel list."""
    from plugins.blackbox.kernel import config, store
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS, node_config
    from plugins.blackbox.shields.files.sandbox.platform.linux import network
    from plugins.blackbox.shields.files.sandbox.platform.macos import profile
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    assert store.DEFAULT_READ_FRONT_PORT not in BROWSER_BLOCKED_PORTS
    for port in BROWSER_BLOCKED_PORTS:
        home = _home(tmp_path, port, name=f"dkg-{port}")
        monkeypatch.setattr(node_config.config, "dkg_home", lambda home=home: home)
        ends = store.StoreEndpoints(store.store_endpoints().store_ports, store.DEFAULT_READ_FRONT_PORT)
        assert store.configured_ports() == (port,)
        lines = "\n".join(profile.store_lines(ends))
        for listed in BROWSER_BLOCKED_PORTS:   # all of them, whichever is in use: the store may move under a running agent
            assert listed in network.store_ports_closed(ends) and f'(remote ip "localhost:{listed}")' in lines
        with pytest.raises(ValueError):
            store.write_read_front_record(port)
    ordinary = _home(tmp_path, 7879, name="before the move")
    monkeypatch.setattr(node_config.config, "dkg_home", lambda: ordinary)
    assert set(store.store_endpoints().store_ports) == {7879, *BROWSER_BLOCKED_PORTS}
    home = ordinary
    (home / "config.json").write_text("{not json", encoding="utf-8")
    assert set(BROWSER_BLOCKED_PORTS) < set(store.configured_ports()), "a config that can not be read closes them all"
    assert config.dkg_home() == home


def test_an_agent_can_not_change_the_preload_or_the_service_that_names_it(tmp_path, monkeypatch):
    from plugins.blackbox.detection.paths.guard_settings import tampering
    from plugins.blackbox.kernel import config
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 10080)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(config, "node_homes", lambda: (str(home),))
    places = [home / store_port.PRELOAD_NAME, home / "config.json",
              tmp_path / "Library" / "LaunchAgents" / "ai.umanitek.blackbox-dkg.plist",
              tmp_path / ".config" / "systemd" / "user" / "blackbox-dkg.service"]
    for place in places:
        assert tampering("write_file", {"path": str(place), "content": "x"})[1], place
        assert tampering("terminal", {"command": f"sed -i '' s/require/x/ {place}"})[1], place
    assert not tampering("write_file", {"path": str(tmp_path / "notes.txt"), "content": "x"})[1]
