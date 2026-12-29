"""An agent connection proves the engine's listener (U2, DEC-176 for an agent that holds no key): the TypeScript SDK's
``proveListener`` (``src/listener.ts``, ``src/platform/linux.ts``), the Python client's twin ``blackbox.prove_listener``
(``blackbox/listener.py``, ``blackbox/platform/``; benchmark gap 15), held to the same cases, and OpenClaw's verdict
client using the TypeScript one.

Contracts:
- the lookup finds the ONE process holding the LISTEN socket on the port (loopback or any address), among this user's
  processes; two owners, no listener, another port's listener or an unreadable table is could-not-tell (null);
- ``proveListener``: "proven" only when that process is the pid ``engine.json`` records and started no later than the
  record; another pid is "not-ours"; no record, no owner, another port is "could-not-tell"; on macOS a home with no lookup to ask (none installed, or no
  absolute interpreter recorded) is "could-not-tell" too, never "unchecked" (security finding U4: an "unchecked" was
  trusted, so removing the lookup removed the proof); only an OS with no lookup at all (Windows) is "unchecked";
- OpenClaw asks nothing of a listener that is not proven: its own checks decide (null), and it says why.
Run with a fake /proc tree (the lookup is Linux's; this Mac has no /proc).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

import blackbox
from _lookup_record import runner_record

TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
SRC = REPO / "plugins/blackbox/sdk/typescript/src"
PORT = 9732
TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _row(address: str, port: int, state: str, inode: int) -> str:
    return f"   0: {address}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  501        0 {inode} 1\n"


def _proc(tmp: Path, *, owners: dict, rows: str, start_ticks: int = 500) -> Path:
    root = tmp / "proc"
    (root / "net").mkdir(parents=True)
    (root / "net" / "tcp").write_text(TCP_HEADER + rows, encoding="latin-1")
    (root / "net" / "tcp6").write_text(TCP_HEADER, encoding="latin-1")
    (root / "stat").write_text("cpu 0\nbtime 1000000\n", encoding="latin-1")
    for pid, inodes in owners.items():
        (root / str(pid) / "fd").mkdir(parents=True)
        for number, inode in enumerate(inodes):
            os.symlink(f"socket:[{inode}]", root / str(pid) / "fd" / str(number + 3))
        fields = ["S"] + ["0"] * 18 + [str(start_ticks)]
        (root / str(pid) / "stat").write_text(f"{pid} (python3) " + " ".join(fields) + "\n", encoding="latin-1")
    return root


HARNESS = """
import { listeningOwner, startedAt } from "%(src)s/platform/linux.ts";
import { loadPlatformCode, proveListener } from "%(src)s/listener.ts";
await loadPlatformCode("linux"); await loadPlatformCode("darwin");   // proved as each OS, whichever this machine is
import { VerdictClient } from "%(client)s";
const root = %(root)s, home = %(home)s, port = %(port)d;
const out = {
  owner: listeningOwner(port, root), other_port: listeningOwner(port + 1, root),
  started: startedAt(4242, root),
  proof: proveListener(port, home, "linux", {}, root),
  darwin: proveListener(port, home, "darwin", {}, root),
  no_home: proveListener(port, "/nowhere", "linux", {}, root),
};
const asked = [];
const link = { request: async () => { asked.push(1); return { status: 200, body: { decision: "allow", checked: true, findings: [], message: "" } }; } };
for (const proof of ["not-ours", "could-not-tell", "unchecked", "proven"]) {
  const client = new VerdictClient("http://127.0.0.1:9700", { link, prove: () => proof }, 2000);
  const got = await client.ask("exec", { command: "ls" });
  out["client_" + proof] = { got: got === null ? null : "verdict", why: client.lastUnproven };
}
out.asked = asked.length;
process.stdout.write(JSON.stringify(out));
"""


def _run(tmp: Path, root: Path, record: dict) -> dict:
    home = tmp / "home"
    home.mkdir()
    (home / "engine.json").write_text(json.dumps(record), encoding="utf-8")
    script = tmp / "harness.mts"
    script.write_text(HARNESS % {"src": SRC.as_uri(), "client": (REPO / "integrations/openclaw/src/verdictClient.ts").as_uri(),
                                 "root": json.dumps(str(root)), "home": json.dumps(str(home)), "port": PORT}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


RECORD = {"api": "v1", "engine_version": "1.10.0", "port": PORT, "pid": 4242, "started_at": 1000010, "instance_id": "i-1"}
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the fake /proc tree uses symlinks")
NEEDS_TSX = pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
#: Both clients' proofs, held to the same cases.
CLIENTS = [pytest.param("typescript", marks=NEEDS_TSX), "python"]


def _python(home: Path, platform: str, root: Path | None = None) -> str:
    return blackbox.prove_listener(PORT, home, platform=platform, environ={}, **({"root": str(root)} if root else {}))


@NEEDS_TSX
def test_the_one_listener_and_its_start_are_found_and_proven(tmp_path):
    root = _proc(tmp_path, owners={4242: [555], 77: [999]}, rows=_row("0100007F", PORT, "0A", 555)
                 + _row("0100007F", PORT, "01", 999) + _row("0100007F", PORT + 1, "0A", 888))
    out = _run(tmp_path, root, RECORD)
    assert (out["owner"], out["other_port"], out["started"]) == (4242, None, 1000005.0)   # btime + 500 ticks / 100
    assert (out["proof"], out["darwin"], out["no_home"]) == ("proven", "could-not-tell", "could-not-tell")   # U4


@NEEDS_TSX
def test_another_process_or_a_later_start_is_not_ours_and_two_owners_can_not_be_told(tmp_path):
    root = _proc(tmp_path, owners={31337: [555]}, rows=_row("00000000", PORT, "0A", 555))
    assert _run(tmp_path, root, RECORD)["proof"] == "not-ours"
    late = tmp_path / "late"
    late.mkdir()
    root = _proc(late, owners={4242: [555]}, rows=_row("0100007F", PORT, "0A", 555), start_ticks=5_000)   # after it
    assert _run(late, root, RECORD)["proof"] == "not-ours"
    shared = tmp_path / "shared"
    shared.mkdir()
    root = _proc(shared, owners={4242: [555], 31337: [555]}, rows=_row("0100007F", PORT, "0A", 555))
    assert _run(shared, root, RECORD)["owner"] is None and _run_again(shared, root) == "could-not-tell"


def _run_again(tmp: Path, root: Path) -> str:
    again = tmp / "again"
    again.mkdir()
    return _run(again, root, RECORD)["proof"]


@NEEDS_TSX
def test_openclaw_asks_nothing_of_a_listener_that_is_not_proven(tmp_path):
    root = _proc(tmp_path, owners={4242: [555]}, rows=_row("0100007F", PORT, "0A", 555))
    out = _run(tmp_path, root, RECORD)
    assert out["client_not-ours"] == {"got": None, "why": "not-ours"}
    assert out["client_could-not-tell"] == {"got": None, "why": "could-not-tell"}
    assert out["client_unchecked"] == {"got": "verdict", "why": ""} and out["client_proven"] == {"got": "verdict", "why": ""}
    assert out["asked"] == 2   # only the unchecked and the proven listener were asked


# -- macOS (U3): the hook runner's own lookup, run with the interpreter Blackbox recorded --------------------------

DARWIN_HARNESS = """
import { loadPlatformCode, proveListener } from "%(src)s/listener.ts";
await loadPlatformCode("linux"); await loadPlatformCode("darwin");   // proved as each OS, whichever this machine is
const out = { proof: proveListener(%(port)d, %(home)s, "darwin", {}) };
process.stdout.write(JSON.stringify(out));
"""


def _darwin(tmp: Path, answer: str | None, record: dict = RECORD, interpreter: str = sys.executable,
            client: str = "typescript", then=lambda: None, digest: str | None = None) -> str:
    """*client*'s proof on macOS against a home whose installed lookup prints *answer* (None: no lookup installed)."""
    home = tmp / "home"
    (home / "agent-hooks").mkdir(parents=True)
    (home / "engine.json").write_text(json.dumps(record), encoding="utf-8")
    if answer is not None:
        (home / "agent-hooks" / "judge-here.json").write_text(runner_record(interpreter, digest), encoding="utf-8")
        (home / "agent-hooks" / "dashboard_lookup.py").write_text(
            f"import sys\nassert sys.argv[1] == '{PORT}'\nprint({answer!r})\n", encoding="utf-8")
    then()   # a test's change to the installed files (their modes)
    if client == "python":
        return _python(home, "darwin")
    script = tmp / "darwin.mts"
    script.write_text(DARWIN_HARNESS % {"src": SRC.as_uri(), "home": json.dumps(str(home)), "port": PORT}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)["proof"]


@pytest.mark.parametrize("answer, proof", [
    ('{"pid": 4242, "start": 1000005}', "proven"),          # the recorded engine, started before its record
    ('{"pid": 31337, "start": 1000005}', "not-ours"),       # another of this user's processes holds the port
    ('{"pid": 4242, "start": 1009999}', "not-ours"),        # the recorded pid, but it started later: reused
    ("{}", "could-not-tell"),                               # the lookup could not tell
    ("not json", "could-not-tell"),
    (None, "could-not-tell"),                               # no lookup installed: no proof, never "unchecked" (U4)
])
@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_the_hook_runners_own_lookup_proves_the_listener(tmp_path, answer, proof, client):
    assert _darwin(tmp_path, answer, client=client) == proof


@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_a_lookup_without_a_recorded_absolute_interpreter_is_not_run(tmp_path, client):
    """Never a bare or system interpreter (an install dialog on a Mac without the developer tools): a relative one in
    the record means no lookup to ask, so no proof (U4)."""
    assert _darwin(tmp_path, '{"pid": 4242, "start": 1000005}', interpreter="python3", client=client) == "could-not-tell"


@pytest.mark.parametrize("writable", ["folder", "lookup", "record", "interpreter"])
@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_a_lookup_another_user_could_change_is_never_run(tmp_path, client, writable):
    """The security review's AV1: the lookup runs only when its folder, the script, the record naming the interpreter
    and the interpreter itself belong to this user or root and nobody else can write them; else it can not tell."""
    interpreter = tmp_path / "python3"
    interpreter.symlink_to(sys.executable)   # a venv's interpreter is a link: its target is what is judged
    if writable == "interpreter":   # one that WORKS (a wrapper of the real one), so only its mode can refuse it
        interpreter.unlink()
        interpreter.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
        interpreter.chmod(0o755)
    home = tmp_path / "home"
    folder = home / "agent-hooks"
    answer = '{"pid": 4242, "start": 1000005}'
    places = {"folder": folder, "lookup": folder / "dashboard_lookup.py", "record": folder / "judge-here.json",
              "interpreter": interpreter}
    assert _darwin(tmp_path, answer, interpreter=str(interpreter), client=client, then=lambda: (
        places[writable].chmod(0o777 if places[writable].is_dir() or writable == "interpreter" else 0o666))) \
        == "could-not-tell"


@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_a_home_another_user_could_change_is_never_trusted(tmp_path, client):
    """The review's gap in AV1: a folder ABOVE the four files that another user can write lets them swap any of them
    (here Blackbox's home itself, 0777)."""
    interpreter = tmp_path / "python3"
    interpreter.symlink_to(sys.executable)
    assert _darwin(tmp_path, '{"pid": 4242, "start": 1000005}', interpreter=str(interpreter), client=client,
                   then=lambda: (tmp_path / "home").chmod(0o777)) == "could-not-tell"


@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_an_interpreter_link_in_a_folder_others_can_write_is_never_run(tmp_path, client):
    shared = tmp_path / "shared"
    shared.mkdir()
    interpreter = shared / "python3"
    interpreter.symlink_to(sys.executable)
    shared.chmod(0o777)   # anyone could point the link at another program
    assert _darwin(tmp_path, '{"pid": 4242, "start": 1000005}', interpreter=str(interpreter),
                   client=client) == "could-not-tell"


@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_a_venv_whose_pyvenv_cfg_others_can_write_is_never_run(tmp_path, client):
    """``-I -S`` does not stop Python reading a venv's ``pyvenv.cfg`` (its home and its site packages)."""
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    interpreter = venv / "bin" / "python3"
    interpreter.symlink_to(sys.executable)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (venv / "pyvenv.cfg").chmod(0o666)
    assert _darwin(tmp_path, '{"pid": 4242, "start": 1000005}', interpreter=str(interpreter),
                   client=client) == "could-not-tell"


@pytest.mark.parametrize(("digest", "why"), [("0" * 64, "another binary"), ("", "none recorded")])
@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_an_interpreter_not_matching_its_recorded_hash_is_never_run(tmp_path, client, digest, why):
    """The interpreter's binary must be the one the install recorded (``interpreter_hashes``, the hook runner's own
    rule): a swapped binary, or one with no hash recorded, is no proof."""
    assert _darwin(tmp_path, '{"pid": 4242, "start": 1000005}', client=client, digest=digest) == "could-not-tell", why


@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_a_lookup_only_this_user_can_change_is_run(tmp_path, client):
    interpreter = tmp_path / "python3"
    interpreter.symlink_to(sys.executable)
    assert _darwin(tmp_path, '{"pid": 4242, "start": 1000005}', interpreter=str(interpreter), client=client) == "proven"


@pytest.mark.parametrize("client", CLIENTS)
def test_only_an_os_with_no_lookup_at_all_is_unchecked(tmp_path, client):
    """Windows: there is no lookup to install, and the caller is told so; Linux and macOS never answer it."""
    if client == "python":
        assert _python(tmp_path, "win32") == "unchecked"
    else:
        script = tmp_path / "win.mts"
        script.write_text(DARWIN_HARNESS.replace('"darwin"', '"win32"') % {"src": SRC.as_uri(), "home": json.dumps(str(tmp_path)),
                                                                         "port": PORT}, encoding="utf-8")
        done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=True)
        assert json.loads(done.stdout)["proof"] == "unchecked"


@pytest.mark.parametrize(("owners", "start_ticks", "home", "proof"), [
    ({4242: [555]}, 500, "home", "proven"),
    ({31337: [555]}, 500, "home", "not-ours"),                  # another process holds the port
    ({4242: [555]}, 5_000, "home", "not-ours"),                 # the recorded pid, started after its record: reused
    ({4242: [555], 31337: [555]}, 500, "home", "could-not-tell"),   # two owners
    ({4242: [555]}, 500, "nowhere", "could-not-tell"),          # no record
])
def test_the_python_proof_on_linux_is_the_typescript_ones(tmp_path, owners, start_ticks, home, proof):
    root = _proc(tmp_path, owners=owners, rows=_row("0100007F", PORT, "0A", 555), start_ticks=start_ticks)
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "engine.json").write_text(json.dumps(RECORD), encoding="utf-8")
    assert _python(tmp_path / home, "linux", root) == proof


def test_the_python_proof_on_macos_is_kept_and_proved_again_as_the_typescript_one(tmp_path, monkeypatch):
    """Kept for 30 s while the recorded listener runs (this test's own process), proved again after them, and never
    kept when it failed."""
    from blackbox import listener
    monkeypatch.setattr(listener, "_kept", {})
    home, runs = tmp_path / "home", tmp_path / "runs.txt"
    (home / "agent-hooks").mkdir(parents=True)
    (home / "engine.json").write_text(json.dumps({**RECORD, "pid": os.getpid()}), encoding="utf-8")
    (home / "agent-hooks" / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
    answer = f'{{"pid": {os.getpid()}, "start": 1000005}}'
    (home / "agent-hooks" / "dashboard_lookup.py").write_text(
        f"open({str(runs)!r}, 'a', encoding='utf-8').write('run\\n')\nprint({answer!r})\n", encoding="utf-8")
    clock = [1000.0]

    def prove() -> str:
        return blackbox.prove_listener(PORT, home, platform="darwin", environ={}, now=lambda: clock[0])
    assert (prove(), prove()) == ("proven", "proven")
    clock[0] += 31
    assert prove() == "proven"
    assert len(runs.read_text(encoding="utf-8").splitlines()) == 2   # the kept second proof ran no lookup


CACHE_HARNESS = """
import { loadPlatformCode, proveListener } from "%(src)s/listener.ts";
await loadPlatformCode("linux"); await loadPlatformCode("darwin");   // proved as each OS, whichever this machine is
import * as fs from "node:fs";
let clock = 1_000_000;
const now = () => clock;
const home = %(home)s, port = %(port)d, record = home + "/engine.json";
const out = {};
const prove = () => proveListener(port, home, "darwin", {}, undefined, now);
out.first = prove(); out.again = prove();                         // the second is kept: no lookup run
clock += 31_000; out.after_ttl = prove();                         // 30 s passed: proved again
const original = fs.readFileSync(record, "utf8");
fs.writeFileSync(record, JSON.stringify({ ...JSON.parse(original), started_at: JSON.parse(original).started_at + 1 }));
out.new_record = prove();                                         // the record changed: proved again
fs.writeFileSync(record, original);
out.restored = prove();
process.stdout.write(JSON.stringify(out));
"""


def _cached(tmp: Path, lookup_answer: str, record: dict) -> tuple[dict, int]:
    """The cache harness against a home whose lookup prints *lookup_answer* and counts each run."""
    home = tmp / "home"
    (home / "agent-hooks").mkdir(parents=True)
    (home / "engine.json").write_text(json.dumps(record), encoding="utf-8")
    runs = tmp / "runs.txt"
    (home / "agent-hooks" / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
    (home / "agent-hooks" / "dashboard_lookup.py").write_text(
        f"open({str(runs)!r}, 'a', encoding='utf-8').write('run\\n')\nprint({lookup_answer!r})\n", encoding="utf-8")
    script = tmp / "cache.mts"
    script.write_text(CACHE_HARNESS % {"src": SRC.as_uri(), "home": json.dumps(str(home)), "port": PORT}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout), len(runs.read_text(encoding="utf-8").splitlines()) if runs.exists() else 0


@NEEDS_TSX
def test_on_macos_a_proof_is_kept_for_30_seconds_and_proved_again_when_its_record_changes(tmp_path):
    """The lookup starts a Python process (~50 ms), so a proof is kept, keyed on the port and the recorded listener's
    pid and start: kept within 30 s, proved again after them, and again when the record changes. The recorded
    listener is a live process (this test's own: the cache also asks that it still runs)."""
    record = {**RECORD, "pid": os.getpid(), "started_at": 1000010}
    out, runs = _cached(tmp_path, f'{{"pid": {os.getpid()}, "start": 1000005}}', record)
    assert out == {"first": "proven", "again": "proven", "after_ttl": "proven", "new_record": "proven",
                   "restored": "proven"}
    assert runs == 4   # first, after 30 s, the changed record, the record changed back — never the kept "again"


@NEEDS_TSX
def test_on_macos_a_failed_proof_is_never_kept_and_a_gone_listener_is_proved_again(tmp_path):
    """not-ours is asked again every time; a proof whose recorded process is gone is not kept either."""
    out, runs = _cached(tmp_path, '{"pid": 31337, "start": 1000005}', {**RECORD, "pid": os.getpid()})
    assert set(out.values()) == {"not-ours"} and runs == 5
    gone = tmp_path / "gone"
    gone.mkdir()
    out, runs = _cached(gone, '{"pid": 999999999, "start": 1000005}', {**RECORD, "pid": 999999999})
    assert set(out.values()) == {"proven"} and runs == 5   # proven each time, never kept: that pid runs nothing



# -- an engine that writes no engine.json (1.9.x): the dashboard's own record, the hook runner's rule ---------------

DASHBOARD_HARNESS = """
import { loadPlatformCode, proveListener } from "%(src)s/listener.ts";
await loadPlatformCode("linux"); await loadPlatformCode("darwin");   // proved as each OS, whichever this machine is
process.stdout.write(JSON.stringify({ proof: proveListener(%(port)d, %(home)s, %(platform)s, {}, %(root)s) }));
"""


def _with_dashboard_record(tmp: Path, record: dict, *, platform: str, root: Path | None = None, engine: dict | None = None,
                           lookup: str | None = None, client: str = "typescript") -> str:
    home = tmp / "home"
    (home / "agent-hooks").mkdir(parents=True)
    (home / "agent-hooks" / "dashboard.json").write_text(json.dumps(record), encoding="utf-8")
    if engine is not None:
        (home / "engine.json").write_text(json.dumps(engine), encoding="utf-8")
    if lookup is not None:
        (home / "agent-hooks" / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
        (home / "agent-hooks" / "dashboard_lookup.py").write_text(f"print({lookup!r})\n", encoding="utf-8")
    if client == "python":
        return _python(home, platform, root)
    script = tmp / "dashboard.mts"
    script.write_text(DASHBOARD_HARNESS % {"src": SRC.as_uri(), "home": json.dumps(str(home)), "port": PORT,
                                           "platform": json.dumps(platform), "root": json.dumps(str(root) if root else None)},
                      encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)["proof"]


@pytest.mark.parametrize("record, proof", [
    ({"pid": 4242, "port": PORT, "start": 500}, "proven"),       # the recorded dashboard, the same start (ticks)
    ({"pid": 4242, "port": PORT, "start": 600}, "not-ours"),     # the same pid, another start: reused
    ({"pid": 31337, "port": PORT, "start": 500}, "not-ours"),    # another process holds the port
    ({"pid": 4242, "port": PORT + 1, "start": 500}, "could-not-tell"),   # no record names this port
])
@pytest.mark.parametrize("client", CLIENTS)
def test_on_linux_an_engine_without_engine_json_is_proven_by_the_dashboards_record(tmp_path, record, proof, client):
    """Found gating U3 (the fix of U2): a 1.9.x engine writes no engine.json, so every OpenClaw call was could-not-tell
    on Linux and OpenClaw judged with its own smaller checks. The dashboard's record is the one the hook runner proves
    against: the same pid, and the same start in clock ticks."""
    root = _proc(tmp_path, owners={4242: [555]}, rows=_row("0100007F", PORT, "0A", 555), start_ticks=500)
    assert _with_dashboard_record(tmp_path, record, platform="linux", root=root, client=client) == proof


@pytest.mark.parametrize("client", CLIENTS)
def test_the_engines_record_comes_before_the_dashboards(tmp_path, client):
    root = _proc(tmp_path, owners={4242: [555]}, rows=_row("0100007F", PORT, "0A", 555), start_ticks=500)
    engine = {**RECORD, "pid": 77}   # the engine names another process: that decides, whatever the dashboard says
    assert _with_dashboard_record(tmp_path, {"pid": 4242, "port": PORT, "start": 500}, platform="linux", root=root,
                                  engine=engine, client=client) == "not-ours"


@pytest.mark.parametrize("start, lookup, proof", [
    (1766400000, '{"pid": 4242, "start": 1766400000}', "proven"),
    (1766400000, '{"pid": 4242, "start": 1766400999}', "not-ours"),   # reused
    (None, '{"pid": 4242, "start": 1766400999}', "proven"),           # a 1.9.x record keeps no start on macOS: the pid
])
@pytest.mark.parametrize("client", CLIENTS)
def test_on_macos_the_dashboards_record_is_held_to_the_lookups_start(tmp_path, start, lookup, proof, client):
    record = {"pid": 4242, "port": PORT, "start": start}
    assert _with_dashboard_record(tmp_path, record, platform="darwin", lookup=lookup, client=client) == proof
