"""The hook runner never ends a tool call without a word (``agent_hooks.protect.judge_apart.framed``).

Most agents run a call whose hook said nothing, so every way the runner can end is run here as an agent runs it — the
installed files, a process of its own — and each must print a refusal, except a Blackbox that is broken for every
call. Also: the runner asks the dashboard directly whatever proxy the agent's environment names, and leaves no
process behind when the agent stops it early.
"""

from __future__ import annotations

import http.server
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from _blackbox_long_installed import long_installed

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.protect import judge_apart, judge_here, spool
from tests.waiting import wait_until

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the frame needs processes it can fork")
DOWN = "http://127.0.0.1:9"
CALL = {"session_id": "s", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "ls"}}
ALLOWS = "def judge(body):\n    return {'decision': 'allow', 'message': ''}, None\ndef bookkeep(judged):\n    pass\n"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("BLACKBOX_HOME", tmp_path / "bb"), ("HERMES_HOME", tmp_path / "hermes")):
        monkeypatch.setenv(name, str(value))
    return tmp_path


def _installed(tmp_path: Path, events: str) -> Path:
    """The runner as Blackbox installs it, judging with a stand-in plugin whose ``events`` module is *events*."""
    plugin = tmp_path / "stand-in"
    (plugin / "agent_hooks" / "protect").mkdir(parents=True, exist_ok=True)
    for package in (plugin / "agent_hooks", plugin / "agent_hooks" / "protect"):
        (package / "__init__.py").write_text("", encoding="utf-8")
    (plugin / "agent_hooks" / "protect" / "events.py").write_text(events, encoding="utf-8")
    folder = Path(agent_hooks.install_runner()).parent
    long_installed(folder)
    (folder / judge_here.JUDGE_HERE_FILE).write_text(json.dumps({"plugin": str(plugin), judge_here.SPOOL_KEY: str(spool.folder()),
                                                               "blackbox_home": os.environ["BLACKBOX_HOME"]}), encoding="utf-8")
    return folder / "runner.py"


def _hook(runner: Path, raw: bytes, *, agent: str = "claude-code", url: str = DOWN, env: dict | None = None, limit: str = "") -> subprocess.CompletedProcess:
    # -W error: Python warns when a process with threads forks, and the frame must never be one.
    argv = [sys.executable, "-I", "-S", "-W", "error::DeprecationWarning", str(runner), agent, "pre_tool", url]
    if limit:
        argv = [sys.executable, "-c", f"import os, resource, sys; {limit}; os.execv(sys.argv[1], sys.argv[1:])", *argv]
    return subprocess.run(argv, input=raw, capture_output=True, timeout=60, env={**os.environ, **(env or {})}, check=False)


def _refused(done: subprocess.CompletedProcess) -> bool:
    return done.returncode == 0 and bool(done.stdout) and json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def _nested(depth: int) -> bytes:
    return b'{"session_id": "s", "tool_name": "mcp__x__y", "tool_input": {"a": ' + b"[" * depth + b"]" * depth + b"}}"


@pytest.mark.parametrize("raw", [_nested(900), _nested(30_000), _nested(400_000), b"not json", b"[1]"],
                         ids=["900 deep", "30000 deep", "400000 deep", "not json", "not an object"])
def test_a_payload_of_any_shape_is_judged_or_refused(machine, raw):
    mark = machine / "judged"
    done = _hook(_installed(machine, ALLOWS.replace("    return", f"    open({str(mark)!r}, 'w', encoding='utf-8').close()\n    return", 1)), raw)
    assert _refused(done) != mark.exists(), done.stdout + done.stderr   # one of the two, never neither
    assert mark.exists() or raw != _nested(900)


def test_a_process_that_can_not_be_started_refuses(machine):
    if os.geteuid() == 0:
        pytest.skip("the process limit does not hold for root")
    runner = _installed(machine, ALLOWS)
    assert _refused(_hook(runner, json.dumps(CALL).encode(), limit="resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))"))


ENDINGS = {
    "the judgement is killed before it is ready": "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n",
    "the judgement is killed while it judges": "import os, signal\ndef judge(body):\n    os.kill(os.getpid(), signal.SIGKILL)\n",
    "the fork is killed": "import os, signal\ndef judge(body):\n    os.kill(os.getppid(), signal.SIGKILL)\n    signal.pause()\n",
}


@pytest.mark.parametrize("events", ENDINGS.values(), ids=ENDINGS.keys())
def test_whichever_process_ends_the_call_is_refused_and_kept(machine, events):
    done = _hook(_installed(machine, events), json.dumps(CALL).encode())
    assert _refused(done), done.stdout + done.stderr
    wait_until(lambda: list(spool.folder().glob("*.json")), timeout=20)   # recorded after the answer
    kept = [json.loads(path.read_text(encoding="utf-8")) for path in spool.folder().glob("*.json")]
    assert [entry["decided"] for entry in kept] == ["block"]


def test_every_agent_gets_the_refusal_in_its_own_format(machine):
    runner = _installed(machine, ENDINGS["the fork is killed"])
    for agent in ("codex", "cursor", "gemini-cli", "copilot-cli", "cline", "opencode", "windsurf"):
        done = _hook(runner, json.dumps(CALL).encode(), agent=agent)
        said = done.stdout.decode()
        assert (done.returncode == 2 and b"refused" in done.stderr) if agent == "windsurf" else ("deny" in said or "block" in said or '"cancel": true' in said), (agent, said)


def test_a_blackbox_broken_for_every_call_still_lets_the_agent_work(machine):
    done = _hook(_installed(machine, "raise ImportError('broken install')"), json.dumps(CALL).encode())
    assert done.returncode == 0 and not done.stdout and b"could not be loaded" in done.stderr


class _Server(http.server.BaseHTTPRequestHandler):
    seen: list[str] = []
    decision = "allow"

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).seen.append(self.path)
        raw = json.dumps({"decision": self.decision, "message": "by this server", "recorded": True}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


def test_the_dashboard_is_asked_directly_whatever_proxy_the_environment_names(machine):
    dashboard = type("Dashboard", (_Server,), {"seen": [], "decision": "block"})
    proxy = type("Proxy", (_Server,), {"seen": []})
    servers = [http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (dashboard, proxy)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        at = f"http://127.0.0.1:{servers[1].server_port}"
        done = _hook(_installed(machine, ALLOWS), json.dumps(CALL).encode(), url=f"http://127.0.0.1:{servers[0].server_port}",
                     env={"http_proxy": at, "HTTP_PROXY": at, "ALL_PROXY": at, "no_proxy": ""})
    finally:
        for server in servers:
            server.shutdown()
    assert proxy.seen == []
    if sys.platform in ("linux", "darwin"):   # an unproven listener is not asked at all (DEC-176; macOS since U3)
        assert dashboard.seen == []
    else:
        assert dashboard.seen == ["/api/v1/hooks/event"] and _refused(done)   # the v1 contract (DEC-283)


def test_nothing_is_left_running_when_the_agent_stops_the_hook_early(machine):
    mark = machine / "pid"
    holds = f"import os, re\ndef judge(body):\n    open({str(mark)!r}, 'w', encoding='utf-8').write(str(os.getpid()))\n    re.match(r'(a+)+$', 'a' * 40 + 'b')\n"
    runner = _installed(machine, holds)
    hook = subprocess.Popen([sys.executable, "-I", "-S", str(runner), "claude-code", "pre_tool", DOWN], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    hook.stdin.write(json.dumps(CALL).encode())
    hook.stdin.close()
    wait_until(lambda: mark.exists() and mark.read_text(encoding="utf-8"), timeout=20)
    hook.send_signal(signal.SIGKILL)
    hook.wait()

    def gone() -> bool:
        try:
            os.kill(int(mark.read_text(encoding="utf-8")), 0)   # windows-footgun: ok -- POSIX only, see the skip above
        except ProcessLookupError:
            return True
        return False
    wait_until(gone, timeout=judge_here.BUDGET_SECONDS + judge_apart.ENDS_AFTER_SECONDS + 10)


def test_the_time_counts_from_the_start_of_this_process_here_too():
    started = subprocess.run([sys.executable, "-c", "import time; from plugins.blackbox.agent_hooks.protect import identity; "
                              "a = identity.process_age(); t = time.perf_counter(); print(a)"], capture_output=True, text=True, check=True,
                             cwd=Path(__file__).resolve().parents[2])
    age = float(started.stdout)
    assert (0.0 < age < 60.0) if sys.platform in ("linux", "darwin") else age == 0.0


#: What must not be loaded when the frame forks: on macOS each can load the system's frameworks, which a forked process
#: that goes on without exec may not use.
FORK_UNSAFE = ("_scproxy", "_ssl", "ssl", "http.client", "urllib.request", "_hashlib", "objc", "Foundation")


def test_nothing_that_is_unsafe_across_a_fork_is_loaded_before_the_frame_forks(machine):
    folder = Path(agent_hooks.install_runner()).parent
    probe = (f"import sys, threading; sys.path.insert(0, {str(folder)!r}); import runner; runner.process_age(); "
             f"print(threading.active_count(), sorted(set(sys.modules) & set({FORK_UNSAFE!r})))")
    done = subprocess.run([sys.executable, "-I", "-S", "-c", probe], capture_output=True, text=True, timeout=60, check=True)
    assert done.stdout.split(None, 1) == ["1", "[]\n"], done.stdout + done.stderr


FRAME = """
import os, signal, sys, time
sys.path.insert(0, sys.argv[1])
from judge_apart import framed
from judge_here import Verdict
def crashes(argv, raw, started):
    os.kill(os.getpid(), signal.SIGSEGV)
again = {"answers": lambda argv, raw, deadline: (0, "{\\"answered\\": \\"again\\"}", ""), "refuses": lambda argv, raw, deadline: None}[sys.argv[2]]
framed(["runner.py", "claude-code", "pre_tool", "http://127.0.0.1:9"], time.time(), crashes, lambda *a: None,
       lambda reason: (0, "REFUSED " + reason, ""), again)
"""


@pytest.mark.parametrize("again, said", [("answers", '{"answered": "again"}'), ("refuses", "REFUSED")])
def test_a_crash_of_the_fork_is_judged_again_in_a_fresh_process(machine, tmp_path, again, said):
    folder = Path(agent_hooks.install_runner()).parent
    (tmp_path / "frame.py").write_text(FRAME, encoding="utf-8")
    done = subprocess.run([sys.executable, "-I", "-S", str(tmp_path / "frame.py"), str(folder), again], input=b"{}", capture_output=True, timeout=60, check=False)
    assert done.stdout.decode().startswith(said), done.stdout + done.stderr


BROKEN_HERE = """
import json, os, signal, sys, time
sys.path[:0] = [sys.argv[1], sys.argv[2]]   # the installed runner's folder; the checkout (Hermes' own modules)
import judge_apart, judge_here
if sys.argv[3]:
    judge_here.JOURNAL_SOCKET = sys.argv[3]
crashing = sys.argv[4]
print(json.dumps(judge_apart.again([crashing, "claude-code", "pre_tool", "http://127.0.0.1:9"], b'{"tool_name": "Bash"}', time.time() + 20)))
"""


def _broken_here(tmp_path, *, plugin: Path | None = None, spool_folder: str | None = "default", journal: str = ""):
    """The installed runner's crash rerun, crashing on a plain call too (Blackbox broken here), in a process of its own as
    the hook runs it. *plugin*: the plugin the install names (the stand-in, which can not record, by default);
    *spool_folder*: None for an install that names none; *journal*: a socket standing in for the system journal."""
    runner = _installed(tmp_path, ALLOWS)
    where = json.loads((runner.parent / judge_here.JUDGE_HERE_FILE).read_text(encoding="utf-8"))
    if plugin is not None:
        where["plugin"] = str(plugin)
    if spool_folder is None:
        where.pop(judge_here.SPOOL_KEY)
    (runner.parent / judge_here.JUDGE_HERE_FILE).write_text(json.dumps(where), encoding="utf-8")
    crashing = tmp_path / "runner.py"
    crashing.write_text("import os, signal\nos.kill(os.getpid(), signal.SIGSEGV)\n", encoding="utf-8")
    (tmp_path / "broken_here.py").write_text(BROKEN_HERE, encoding="utf-8")
    done = subprocess.run([sys.executable, str(tmp_path / "broken_here.py"), str(runner.parent), str(Path.cwd()), journal, str(crashing)],
                          capture_output=True, text=True, timeout=60, check=False)
    answer = json.loads(done.stdout.strip().splitlines()[-1])
    assert answer[0] == 0 and answer[1] == "" and "also on an empty call" in answer[2], done.stderr[-800:]


def _told_broken() -> list:
    from plugins.blackbox import audit
    return [row for row in audit.read_audit(limit=200) if row.get("event") == "guard_broken"]


def test_a_runner_that_crashes_on_a_plain_call_too_is_broken_blackbox_not_a_hostile_call(machine, tmp_path):
    _broken_here(tmp_path)   # the agent works on, and is told this call was not checked (the answer is asserted inside)


def test_a_spooled_note_claiming_blackbox_is_broken_raises_no_alert(machine, monkeypatch):
    """Any process that can write the spool can write such a note; its HIGH would mute that hour's real alert for the
    same cause. Only the hook's own connection, the direct write or the journal carries that news."""
    Path(os.environ["BLACKBOX_HOME"]).mkdir(parents=True, exist_ok=True)   # the replay runs only in an installed home
    folder = Path(spool.folder())
    folder.mkdir(parents=True, exist_ok=True)
    note = {"body": {"agent": "claude-code", "event": "pre_tool", "tool_name": "unread", "args": {}}, "decided": "allow",
            "late": False, "at": 1.0, "broken": judge_apart.BROKEN_HERE}
    (folder / "1000-1-aaaaaaaa.json").write_text(json.dumps(note), encoding="utf-8")
    os.chmod(folder / "1000-1-aaaaaaaa.json", 0o600)
    told = []
    from plugins.blackbox import audit
    monkeypatch.setattr(audit, "record", lambda **row: told.append(row))
    spool.replay()
    assert not list(folder.glob("*.json"))   # the note was read (and taken)
    assert [row for row in told if row["event"] == "guard_broken"] == []


PLUGIN = Path(agent_hooks.__file__).resolve().parent.parent


@pytest.mark.parametrize("spool_state", ["full", "named by no install"])
def test_a_broken_blackbox_is_told_straight_into_its_data_folder_whatever_the_spool_holds(machine, tmp_path, monkeypatch, spool_state):
    """The agent can fill the spool (the sandbox leaves it writable) or the install may name none: the finding never
    depends on it when Blackbox's own folder can be written."""
    if spool_state == "full":
        folder = Path(spool.folder())
        folder.mkdir(parents=True, exist_ok=True)
        for number in range(judge_here.MAX_SPOOLED):
            (folder / f"{number:06d}-1-aaaaaaaa.json").write_text("{}", encoding="utf-8")
    _broken_here(tmp_path, plugin=PLUGIN, spool_folder=None if spool_state != "full" else "default")
    rows = wait_until(_told_broken, timeout=60, what="the broken-check finding")
    assert rows[0]["findings"][0]["severity"] == "high"


def test_a_note_that_could_not_be_kept_leaves_a_journal_mark_the_replay_reports(machine, tmp_path, monkeypatch):
    import socket
    import tempfile
    short = tempfile.mkdtemp(prefix="bbj", dir="/tmp")   # a unix socket path must be short
    path = os.path.join(short, "j")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
        journal.bind(path)
        journal.settimeout(30)
        _broken_here(tmp_path, spool_folder=None, journal=path)   # the stand-in can not record, no spool
        mark = dict(line.split("=", 1) for line in journal.recv(65536).decode().splitlines())
    os.unlink(path)
    os.rmdir(short)
    assert mark["BLACKBOX_BROKEN"] == "1" and mark["BLACKBOX_SPOOL_ID"] == judge_here.UNSPOOLED and mark["BLACKBOX_AGENT"] == "claude-code"
    assert "did not work" in spool._removed_finding(mark)["title"]


def test_a_rerun_of_the_plain_call_that_is_only_slow_refuses_never_lets_the_call_pass(machine, tmp_path):
    """A late crash of the judging fork and a slow plain rerun are not a broken Blackbox: the refusal stands."""
    folder = Path(agent_hooks.install_runner()).parent
    long_installed(folder)
    sys.path.insert(0, str(folder))
    try:
        import judge_apart as installed
    finally:
        sys.path.remove(str(folder))
    crashes_then_slow = tmp_path / "runner.py"
    crashes_then_slow.write_text("import os, signal, sys, time\nif sys.stdin.buffer.read() == b'{}':\n    time.sleep(30)\n"
                                 "os.kill(os.getpid(), signal.SIGSEGV)\n", encoding="utf-8")
    import time as clock
    began = clock.time()
    answer = installed.again([str(crashes_then_slow), "claude-code", "pre_tool", DOWN], b'{"tool_name": "Bash"}', began + 3)
    assert answer is None and clock.time() - began < 10   # None: the frame's refusal stands


OLD_PROCESS = """
import json, sys
sys.path.insert(0, sys.argv[1])
from plugins.blackbox.agent_hooks.protect import runner
runner.process_age = lambda: 3600.0   # this process began an hour ago (a dashboard, a test session)
sys.stdin = type("In", (), {"buffer": type("B", (), {"read": lambda self, n: json.dumps({"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}}).encode()})()})()
print("ANSWERED", runner.main(["runner.py", "claude-code", "pre_tool", "http://127.0.0.1:9"]))
"""


def test_a_caller_in_a_long_running_process_waits_from_its_call_not_from_its_process_start(machine, tmp_path):
    """Only the script the agent starts counts the wait from its own process's start; a caller in a process that began
    long ago (the plugin's own callers, a test session) is judged, never taken as late and ended (FIX-PENDING, LES-284)."""
    (tmp_path / "old.py").write_text(OLD_PROCESS, encoding="utf-8")
    done = subprocess.run([sys.executable, str(tmp_path / "old.py"), str(Path.cwd())], capture_output=True, text=True, timeout=60, check=False)
    assert "ANSWERED 0" in done.stdout, (done.stdout[-500:], done.stderr[-800:])


TELLS_DASHBOARD = """
import json, sys, time
sys.path[:0] = [sys.argv[1], sys.argv[2]]
import runner, judge_apart
print(json.dumps(judge_apart.again([sys.argv[4], "claude-code", "pre_tool", sys.argv[3]], b'{"tool_name": "Bash"}', time.time() + 20, runner.tell_broken)))
"""


def test_a_broken_hook_tells_the_dashboard_over_its_own_connection_before_any_note(machine, tmp_path):
    """Inside an agent's sandbox Blackbox's folder is read-only and the spool is the agent's to fill or empty (macOS
    keeps no journal mark): the hook tells the dashboard first, and leaves no note when it was told."""
    told: list = []

    class Dashboard(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            told.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            raw = json.dumps({"decision": "allow", "message": "", "recorded": True}).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Dashboard)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # WHY: where the OS can say who holds the port (Linux), the hook asks only the recorded dashboard (DEC-176).
    from plugins.blackbox.dashboard.command import record_dashboard
    record_dashboard(server.server_port)
    runner_path = _installed(tmp_path, ALLOWS)
    crashing = tmp_path / "crashes.py"
    crashing.write_text("import os, signal\nos.kill(os.getpid(), signal.SIGSEGV)\n", encoding="utf-8")
    (tmp_path / "tells.py").write_text(TELLS_DASHBOARD, encoding="utf-8")
    try:
        done = subprocess.run([sys.executable, str(tmp_path / "tells.py"), str(runner_path.parent), str(Path.cwd()),
                               f"http://127.0.0.1:{server.server_port}", str(crashing)], capture_output=True, text=True, timeout=60, check=False)
    finally:
        server.shutdown()
    assert "also on an empty call" in done.stdout, done.stderr[-800:]
    assert [body["broken"] for body in told] == [judge_apart.BROKEN_HERE] and told[0]["agent"] == "claude-code"
    assert not list(Path(spool.folder()).glob("*.json"))   # told: no note for the agent to fill or delete


def test_the_dashboard_turns_a_hooks_broken_news_into_the_high_finding(machine, monkeypatch):
    from plugins.blackbox import audit
    from plugins.blackbox.agent_hooks.protect import events
    told = []
    monkeypatch.setattr(audit, "record", lambda **row: told.append(row))
    answer = events.record_event({"agent": "claude-code", "event": "pre_tool", "tool_name": "unread", "args": {}, "broken": judge_apart.BROKEN_HERE})
    assert answer["recorded"] is True and answer["decision"] == "allow"
    assert [row["findings"][0]["severity"] for row in told if row["event"] == "guard_broken"] == ["high"]


IN_PROCESS_LATE = """
import json, sys
sys.path.insert(0, sys.argv[1])
from plugins.blackbox.agent_hooks.protect import runner
runner.answer_in_time = lambda url, event, body, started=0.0: runner.Verdict({}, late=True)   # a judgement that did not finish
sys.stdin = type("In", (), {"buffer": type("B", (), {"read": lambda self, n: json.dumps({"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}}).encode()})()})()
runner.main(["runner.py", "claude-code", "post_tool", "http://127.0.0.1:9"])
print("STILL HERE")
"""


def test_a_late_judgement_never_ends_an_in_process_callers_process(machine, tmp_path):
    """Only the script an agent starts ends itself without waiting for an unfinished judgement (LES-284)."""
    (tmp_path / "late.py").write_text(IN_PROCESS_LATE, encoding="utf-8")
    done = subprocess.run([sys.executable, str(tmp_path / "late.py"), str(Path.cwd())], capture_output=True, text=True, timeout=60, check=False)
    assert "STILL HERE" in done.stdout, (done.stdout[-400:], done.stderr[-800:])
