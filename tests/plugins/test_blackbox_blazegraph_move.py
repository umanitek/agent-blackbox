"""A Blazegraph container is published again on a listed port, or everything is as before.

``scripts/blackbox-blazegraph-move.mjs``: the container is replaced, its volume never; the node is
pointed at the new one only when it shows the same records; a move cut short at any step is settled
by ``finish``, which always goes forward and, when it cannot, tries again at the next start. Docker is a stand-in that keeps its containers in a file and refuses to remove a
volume; the store is a small server that answers on every port it is published on.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
NAME = "dkg-blazegraph-n"
PATH_IN_STORE = "/bigdata/namespace/n/sparql"

DOCKER = r'''#!PYTHON
import json, os, sys
from pathlib import Path
state = Path(os.environ["DOCKER_STATE"]); args = sys.argv[1:]
boxes = json.loads(state.read_text()); log = state.with_suffix(".log")
with log.open("a") as out: out.write(" ".join(args) + "\n")
def save():   # whole or not at all: the test reads it meanwhile
    written = state.with_suffix(".tmp"); written.write_text(json.dumps(boxes)); written.replace(state)
def need(name):
    if name not in boxes: sys.exit(f"No such container: {name}")
    return boxes[name]
if "-v" in args[1:] and args[0] == "rm" or args[0] == "volume": sys.exit("a volume must never be removed")
if args[0] == os.environ.get("DOCKER_FAILS"): sys.exit("the stand-in was told to fail")
if args[0] == "ps":
    on = next((a.partition("=")[2] for a in args if a.startswith("volume=")), None)
    print("\n".join(name for name, box in boxes.items() if on is None or box["up"] and box["volume"] == on))
elif args[0] == "inspect":
    box = need(args[1])
    print(json.dumps([{"HostConfig": {"PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(box["port"])}]},
        "RestartPolicy": {"Name": box["restart"]}}, "State": {"Running": box["up"]}, "Mounts": [{"Type": "volume", "Name": box["volume"], "Destination": "/data"}]}]))
elif args[0] == "stop": need(args[-1])["up"] = False; save()
elif args[0] == "start":
    box = need(args[-1]); box["up"] = True; save()
    if sum(b["up"] and b["volume"] == box["volume"] for b in boxes.values()) > 1: state.with_suffix(".two").write_text("two stores on one volume")
elif args[0] == "update": need(args[-1])["restart"] = args[2]; save()
elif args[0] == "rename": boxes[args[2]] = boxes.pop(args[1]) if args[1] in boxes else need(args[1]); save()
elif args[0] == "rm": need(args[-1]); del boxes[args[-1]]; save()
elif args[0] == "run":   # NEW_VOLUME: a provisioner that made the container on another volume
    boxes[args[1]] = {"port": int(args[2]), "restart": "unless-stopped", "up": True,
                      "volume": os.environ.get("NEW_VOLUME") or args[1] + "-data"}; save()
if args[0] == os.environ.get("CUT_AFTER"): os.kill(os.getppid(), 9)
'''
#: The provisioner's place: reuses the named container, else makes it on the port it is given.
PROVISIONER = r"""
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
const [, , , namespace, port] = process.argv; const name = `dkg-blazegraph-${namespace}`;
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' });
if (!docker('ps').split('\n').includes(name)) docker('run', name, port); else docker('start', name);
writeFileSync(`${process.env.DOCKER_STATE}.heap`, process.env.BLACKBOX_BLAZEGRAPH_HEAP ?? 'unset');
const at = JSON.parse(docker('inspect', name))[0].HostConfig.PortBindings['8080/tcp'][0].HostPort;
console.log(JSON.stringify({ url: `http://127.0.0.1:${at}/bigdata/namespace/${namespace}/sparql`, port: Number(at), containerName: name }));
"""


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class _Bench:
    """One node home with its container on an ordinary port, and the store behind both ports."""

    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        from plugins.blackbox.sync.store_port import port as module
        self.old, self.new = _free_port(), _free_port()
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (self.new,))
        self.home = tmp_path / "dkg"
        self.home.mkdir()
        module.prepare(self.home)
        self.config = self.home / "config.json"
        self.config.write_text(json.dumps({"name": "n", "store": {"backend": "blazegraph", "options": {
            "url": self.url(self.old), "managedByDkg": True}}}), encoding="utf-8")
        tools = tmp_path / "bin"
        tools.mkdir()
        (tools / "docker").write_text(DOCKER.replace("#!PYTHON", f"#!{sys.executable}"), encoding="utf-8")
        (tools / "docker").chmod(0o755)
        self.scripts = tmp_path / "scripts"
        self.scripts.mkdir()
        shutil.copy(SCRIPTS / "blackbox-blazegraph-move.mjs", self.scripts)
        (self.scripts / "blackbox-blazegraph.mjs").write_text(PROVISIONER, encoding="utf-8")
        self.state = tmp_path / "docker.json"
        self.boxes = {NAME: {"port": self.old, "restart": "unless-stopped", "up": True, "volume": f"{NAME}-data"}}
        self.state.write_text(json.dumps(self.boxes), encoding="utf-8")
        self.env = {"PATH": f"{tools}:{os.environ['PATH']}", "DOCKER_STATE": str(self.state)}
        self.held = {self.old: 473, self.new: 473}

    def url(self, port: int) -> str:
        return f"http://127.0.0.1:{port}{PATH_IN_STORE}"

    def run(self, mode: str, **env: str) -> subprocess.CompletedProcess:
        more = ["checkout", "n"] if mode == "move" else []
        return subprocess.run([str(NODE), str(self.scripts / "blackbox-blazegraph-move.mjs"), mode, str(self.home), *more],
                              env={**self.env, **env}, capture_output=True, text=True, timeout=120, check=False)

    def containers(self) -> dict:
        return json.loads(self.state.read_text(encoding="utf-8"))

    def node_url(self) -> str:
        return json.loads(self.config.read_text(encoding="utf-8"))["store"]["options"]["url"]

    def as_before(self) -> bool:
        return (self.containers() == self.boxes and self.node_url() == self.url(self.old)
                and not (self.home / "blackbox-store-move.json").exists())

    def moved(self) -> bool:
        box = self.containers().get(NAME)
        return (box == {**self.boxes[NAME], "port": self.new} and self.node_url() == self.url(self.new)
                and self.record().get("switched") is True and not self.state.with_suffix(".two").exists())

    def record(self) -> dict:
        path = self.home / "blackbox-store-move.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    def serves_from_old(self) -> bool:
        """As before the move, and the next start tries again."""
        return (self.containers() == self.boxes and self.node_url() == self.url(self.old)
                and self.record().get("pending") is True and "held" not in self.record())

    def asked(self) -> str:
        return self.state.with_suffix(".log").read_text(encoding="utf-8")


@pytest.fixture
def bench(tmp_path, monkeypatch):
    made = _Bench(tmp_path, monkeypatch)

    class _Store(http.server.BaseHTTPRequestHandler):
        def _answer(self) -> None:
            port = self.server.server_address[1]
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            up = any(box["up"] and box["port"] == port for box in made.containers().values())
            text = f'<data rangeCount="{made.held[port]}" milliseconds="1"/>' if "ESTCARD" in self.path else "{}"
            self.send_response(200 if up else 503)
            self.end_headers()
            self.wfile.write(text.encode())

        do_GET = do_POST = _answer

        def log_message(self, *_args) -> None:
            pass
    over = threading.Event()

    def publish(port: int) -> None:
        """As Docker does: the port is taken while a container that runs is published on it."""
        server = None
        while not over.is_set():
            wanted = any(box["up"] and box["port"] == port for box in made.containers().values())
            if wanted and server is None:
                server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Store)
                threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
            elif server is not None and not wanted:
                server.shutdown()
                server.server_close()
                server = None
            over.wait(0.02)
        if server is not None:
            server.shutdown()
            server.server_close()
    threads = [threading.Thread(target=publish, args=(port,), daemon=True) for port in (made.old, made.new)]
    for thread in threads:
        thread.start()
    yield made
    over.set()
    for thread in threads:
        thread.join()


def test_the_container_moves_with_its_volume_and_the_old_one_never_starts_by_itself(bench):
    done = bench.run("move")
    assert done.returncode == 0, done.stderr
    assert bench.node_url() == bench.url(bench.new) and "from the same data volume: 473 records (473 before the move)" in done.stderr
    boxes = bench.containers()
    aside = next(name for name in boxes if name != NAME)
    assert boxes[NAME] == {"port": bench.new, "restart": "unless-stopped", "up": True, "volume": f"{NAME}-data"}
    assert (boxes[aside]["up"], boxes[aside]["restart"], boxes[aside]["volume"]) == (False, "no", f"{NAME}-data")
    assert bench.run("done").returncode == 0 and list(bench.containers()) == [NAME]
    assert not (bench.home / "blackbox-store-move.json").exists()
    assert bench.run("move").returncode == 0 and list(bench.containers()) == [NAME], "a second run changes nothing"


def test_a_writer_on_the_old_port_during_the_move_can_not_keep_the_store_there(bench):
    """Review 2026-12-18 (LES-167, a concurrent writer): a web page writes to the old, open port
    throughout the move. The old container is stopped before anything is decided, so its writes
    are in the volume the new container opens, and they never send the store back."""
    over = threading.Event()

    def write() -> None:
        written = 473
        while not over.is_set():
            written += 1
            bench.held[bench.old] = written
            over.wait(0.01)
    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    done = bench.run("move")
    over.set()
    writer.join()
    assert done.returncode == 0 and bench.moved(), done.stderr


def test_a_container_on_another_volume_is_not_used_and_the_next_start_tries_again(bench):
    done = bench.run("move", NEW_VOLUME="another")
    assert done.returncode == 1 and "does not open the old one's data volume" in done.stderr and bench.serves_from_old()
    assert bench.run("finish", NEW_VOLUME="another").returncode == 0 and bench.serves_from_old(), "on the old port meanwhile"
    assert "does not open" in (bench.home / "blackbox-store-move.log").read_text(encoding="utf-8")
    assert bench.run("finish").returncode == 0 and bench.moved()


def test_counts_that_differ_are_told_and_never_decide(bench):
    """Records written before the old container stopped are in the volume the new one opens."""
    bench.held[bench.new] = 480
    done = bench.run("move")
    assert done.returncode == 0 and bench.moved() and "480 records (473 before the move)" in done.stderr, done.stderr


@pytest.mark.parametrize("step", ["stop", "update", "rename", "run"])
def test_a_step_that_fails_is_tried_again_at_the_nodes_next_start(bench, step):
    """Nothing is undone on a Docker error: the record stays, and the next start goes on from it."""
    assert bench.run("move", DOCKER_FAILS=step).returncode == 1
    assert bench.record().get("tries") == 1 and "held" in bench.record()
    assert bench.run("finish").returncode == 0 and bench.moved()


def test_a_failure_that_lasts_lets_the_old_container_serve_so_the_node_is_not_down_for_good(bench):
    for _ in range(4):
        assert bench.run("finish" if bench.record() else "move", DOCKER_FAILS="run").returncode == 1
    assert bench.run("finish", DOCKER_FAILS="run").returncode == 0 and bench.serves_from_old()
    assert "the container could not be started" in bench.record()["servedOld"]["why"], "said, for the HIGH event"
    assert bench.run("finish").returncode == 0 and bench.moved(), "and a later start still moves it"


def test_the_old_port_serving_again_is_loud_once_per_fallback(bench, tmp_path, monkeypatch, caplog):
    """Review 2026-12-18: `blackbox status` and the dashboard say it, and the dashboard's beat records a
    HIGH event once for each time the old container served again."""
    from types import SimpleNamespace
    from plugins.blackbox import sync
    from plugins.blackbox.sync import store_port
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    cfg = SimpleNamespace(dkg_home=str(bench.home))
    assert sync.store_fallback_check(cfg) == "" and store_port.fell_back(bench.home) is None
    assert bench.run("move", NEW_VOLUME="another").returncode == 1 and bench.serves_from_old()
    assert "moved BACK to its old port" in store_port.exposure(bench.home)[0]
    assert "data volume" in sync.store_fallback_check(cfg)
    assert sync.store_fallback_check(cfg) == "", "once per fallback"
    assert bench.run("finish", NEW_VOLUME="another").returncode == 0 and "data volume" in sync.store_fallback_check(cfg), \
        "a new one is said again"
    assert bench.run("finish").returncode == 0 and bench.moved() and sync.store_fallback_check(cfg) == ""


@pytest.mark.parametrize("step", ["start", "inspect", "ps", "stop", "update", "rename", "run"])
def test_a_power_cut_after_any_step_is_completed_at_the_nodes_next_start(bench, step):
    bench.run("move", CUT_AFTER=step, BLACKBOX_BLAZEGRAPH_HEAP="2g")   # `run` and `start` kill the provisioner only
    done = bench.run("finish")
    assert done.returncode == 0 and bench.moved(), done.stderr
    heap = Path(f"{bench.state}.heap").read_text(encoding="utf-8")
    assert heap == "2g", "the node's service does not have the installer's settings"


def test_a_cut_while_going_back_still_goes_forward(bench):
    assert bench.run("move", CUT_AFTER="rm", NEW_VOLUME="another").returncode == -9
    assert bench.run("finish").returncode == 0 and bench.moved()


def test_an_undone_install_puts_the_old_container_back_for_good(bench):
    assert bench.run("move", BLACKBOX_STORE_MOVE_RUN="r1").returncode == 0
    assert bench.run("back", BLACKBOX_STORE_MOVE_RUN="r1").returncode == 0 and bench.as_before()
    assert bench.run("finish").returncode == 0 and bench.as_before()


def test_a_later_install_that_fails_never_undoes_an_earlier_runs_move(bench):
    """`done` was cut off: the switched record stays. Another run's rollback must leave it alone."""
    assert bench.run("move", BLACKBOX_STORE_MOVE_RUN="r1").returncode == 0
    for other in ("r2", ""):
        assert bench.run("back", BLACKBOX_STORE_MOVE_RUN=other).returncode == 0 and bench.moved()
    assert bench.run("move", BLACKBOX_STORE_MOVE_RUN="r2").returncode == 0 and bench.moved()
    assert bench.run("back", BLACKBOX_STORE_MOVE_RUN="r2").returncode == 0 and bench.moved(), "a run that moved nothing"


def test_going_back_with_the_old_container_gone_keeps_the_node_on_the_new_one(bench):
    assert bench.run("move", BLACKBOX_STORE_MOVE_RUN="r1").returncode == 0
    bench.state.write_text(json.dumps({NAME: bench.containers()[NAME]}), encoding="utf-8")
    assert bench.run("back", BLACKBOX_STORE_MOVE_RUN="r1").returncode == 0
    assert bench.node_url() == bench.url(bench.new) and list(bench.containers()) == [NAME]


def test_a_log_that_can_not_be_written_stops_nothing(bench):
    (bench.home / "blackbox-store-move.log").mkdir()
    assert bench.run("move").returncode == 0 and bench.moved()


def test_an_old_container_started_by_hand_never_shares_the_volume(bench):
    assert bench.run("move", CUT_AFTER="rename").returncode == -9
    boxes = bench.containers()
    next(box for name, box in boxes.items() if name != NAME)["up"] = True
    bench.state.write_text(json.dumps(boxes), encoding="utf-8")
    assert bench.run("finish").returncode == 0 and bench.moved()


def test_two_runs_take_turns_also_after_a_killed_one(bench):
    assert bench.run("move", CUT_AFTER="stop").returncode == -9
    results = []
    both = [threading.Thread(target=lambda: results.append(bench.run("move"))) for _ in range(2)]
    for each in both:
        each.start()
    for each in both:
        each.join()
    assert [each.returncode for each in results] == [0, 0] and bench.moved(), [each.stderr for each in results]
    assert bench.asked().count("rename ") == 1


def test_while_docker_does_not_answer_nothing_is_decided(bench):
    assert bench.run("move", CUT_AFTER="rename").returncode == -9
    before = (bench.containers(), bench.node_url())
    assert bench.run("finish", DOCKER_FAILS="ps").returncode == 1
    assert (bench.containers(), bench.node_url()) == before and bench.run("finish").returncode == 0 and bench.moved()


def test_another_store_chosen_since_ends_it(bench):
    assert bench.run("move", NEW_VOLUME="another").returncode == 1
    bench.config.write_text(json.dumps({"store": {"backend": "oxigraph-server", "options": {"port": 10080}}}), encoding="utf-8")
    assert bench.run("finish").returncode == 0 and bench.record() == {} and bench.containers() == bench.boxes


def test_a_container_with_its_data_elsewhere_is_not_touched(bench):
    bench.boxes[NAME]["volume"] = "an old place"
    bench.state.write_text(json.dumps(bench.boxes), encoding="utf-8")
    done = bench.run("move")
    assert done.returncode == 1 and "is not touched" in done.stderr and bench.containers() == bench.boxes
    assert json.loads((bench.home / "blackbox-store-move.json").read_text(encoding="utf-8")) == {"refused": "volume"}
    assert bench.run("finish").returncode == bench.run("back").returncode == bench.run("done").returncode == 0
    assert bench.containers() == bench.boxes and not any(word in bench.asked() for word in ("stop", "rename", "rm "))
