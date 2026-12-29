"""OpenClaw on a busy computer: a slow identity check never skips Blackbox's verdict (BB-208).

Before it takes Blackbox's answer, the plugin proves that what listens on the port is Blackbox, by asking the hook
runner's lookup (a Python process: macOS's libproc, Linux's socket marks). A lookup slower than 2 s was read as "could
not tell", so Blackbox was never asked and the plugin's own, shallower checks decided: in Block mode a package the
verified graph lists was let through. Contract, on the shipped bundle:

- a slow lookup is waited for, and a stuck one is asked again beside it, within the call's 6.5 s: Blackbox then decides;
- a lookup that never answers in time: Block refuses the call; Audit lets the plugin's own checks decide and records that
  Blackbox did not check it;
- with nothing listening on the port Blackbox is stopped, which never stops the agent, however slow the lookup is;
- a person's switch from Audit to Block reaches OpenClaw's copy of the mode in the next sweep round (5 s), so the refusal
  above is theirs too;
- the wait does not freeze OpenClaw (the SDK's ``proveListenerInTime`` leaves the event loop running).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import test_blackbox_openclaw_bundle as bundle
from _blackbox_loader import load_blackbox
from _lookup_record import runner_record

MALWARE_INSTALL, REPO = bundle.MALWARE_INSTALL, bundle.REPO
node, service = bundle.node, bundle.service   # its fixtures: node, and the stand-in for Blackbox's service

PLATFORM = "darwin" if sys.platform == "darwin" else "linux"
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no listener proof on Windows")
LOOKUP = REPO / "plugins/blackbox/agent_hooks/protect/platform" / ("macos.py" if PLATFORM == "darwin" else "linux.py")
TSX = REPO / "node_modules/.bin/tsx"
SDK_SRC = REPO / "plugins/blackbox/sdk/typescript/src"
#: What the lookup does before it answers (Python, run in the lookup's own process).
SLOW = "import threading; threading.Event().wait(3)"                      # late, past the old 2 s
STUCK = "import signal; signal.pause()"                                   # never answers
STUCK_ONCE = ("import os, signal\ntry: os.close(os.open(__file__ + '.ran', os.O_CREAT | os.O_EXCL))\n"
              "except FileExistsError: pass\nelse: signal.pause()")       # the first one hangs, the next answers

#: Two lookups run beside each other and one of them fails first: ``{0}`` what the first one does, ``{1}`` the second.
BESIDE = ("import os, sys, threading\ntry: os.close(os.open(__file__ + '.ran', os.O_CREAT | os.O_EXCL))\n"
          "except FileExistsError: {1}\nelse: {0}")
LATER, FAILS = "threading.Event().wait({})", "threading.Event().wait({}); sys.exit(1)"
FIRST_FAILS = BESIDE.format(FAILS.format(2.8), LATER.format(1.6))    # fails at 2.8 s; the second answers at 3.6 s
SECOND_FAILS = BESIDE.format(LATER.format(3.6), FAILS.format(0.1))   # the second fails at 2.1 s; the first answers at 3.6 s
FAILS_BESIDE_STUCK = BESIDE.format("import signal; signal.pause()", FAILS.format(0.1))   # one fails, the other never answers


@pytest.fixture
def lookup(tmp_path, monkeypatch):
    """``lookup(before)``: the stand-in Blackbox is recorded with the real lookup, which runs *before* first."""
    record_stand_in = bundle._record_stand_in

    def install(before: str) -> None:
        def recorded(folder_of: Path, url: str) -> None:
            record_stand_in(folder_of, url)
            folder = folder_of / ".hermes" / "blackbox" / "agent-hooks"
            if PLATFORM == "linux":   # the dashboard's record on Linux: its sockets' kernel marks, which the lookup reads
                port = url.rsplit(":", 1)[1]
                told = subprocess.run([sys.executable, "-I", str(LOOKUP), "--marks", port], capture_output=True, text=True,
                                      timeout=30, check=False).stdout
                row = json.loads((folder / "dashboard.json").read_text(encoding="utf-8"))
                row["listeners"] = [{"inode": inode, "cookie": cookie} for inode, cookie, _uid in json.loads(told)["marks"]]
                (folder / "dashboard.json").write_text(json.dumps(row), encoding="utf-8")
                (folder / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
            source = LOOKUP.read_text(encoding="utf-8")
            (folder / "dashboard_lookup.py").write_text(source.replace("from __future__ import annotations\n",
                                                        f"from __future__ import annotations\n{before}\n", 1), encoding="utf-8")
        monkeypatch.setattr(bundle, "_record_stand_in", recorded)
    return install


def _findings(tmp_path: Path) -> list[tuple[str, str]]:
    rows = (tmp_path / "blackbox" / "findings.openclaw.jsonl").read_text(encoding="utf-8").splitlines()
    return [(row["finding"]["identifier"], row["detail"]["decision"]) for row in map(json.loads, rows)]


@pytest.mark.parametrize("before", [SLOW, STUCK_ONCE, FIRST_FAILS, SECOND_FAILS],
                         ids=["slow", "stuck once", "the first fails beside the second", "the second fails beside the first"])
def test_a_slow_identity_check_still_gets_blackboxs_verdict(node, tmp_path, service, lookup, before):
    lookup(before)
    assert bundle._blocked(node, tmp_path, {"mode": "block"}, commands=[MALWARE_INSTALL], service=service["url"]) == {MALWARE_INSTALL: True}
    assert [body["args"]["command"] for body in service["asked"]] == [MALWARE_INSTALL]   # Blackbox decided, not the plugin


@pytest.mark.parametrize("before, mode, refused", [(STUCK, "block", True), (STUCK, "audit", False),
                                                   (FAILS_BESIDE_STUCK, "block", True)],
                         ids=["block", "audit", "block, one fails beside the stuck one"])
def test_an_identity_check_that_never_answers_is_refused_in_block_and_recorded_in_audit(node, tmp_path, service, lookup,
                                                                                        before, mode, refused):
    lookup(before)
    assert bundle._blocked(node, tmp_path, {"mode": mode}, commands=["echo hello"], service=service["url"]) == {"echo hello": refused}
    assert service["asked"] == []   # nothing unproven is asked
    assert _findings(tmp_path) == [("fileaccess:exec:unread-call", "block" if refused else "flag")]


def test_a_stopped_blackbox_never_stops_the_agent_however_slow_the_check_is(node, tmp_path, lookup, monkeypatch):
    import http.server
    server = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    lookup(STUCK)
    bundle._record_stand_in(tmp_path, url)   # recorded while it runs
    server.server_close()                    # then it stops, and its record stays
    monkeypatch.setattr(bundle, "_record_stand_in", lambda *_: None)
    assert bundle._blocked(node, tmp_path, {"mode": "block"}, commands=["echo hello"], service=url) == {"echo hello": False}


def test_a_switch_to_block_reaches_openclaw_in_the_next_sweep_round(node, tmp_path, service, lookup, monkeypatch):
    attach, settings = load_blackbox("attach"), load_blackbox("kernel.settings")
    person = tmp_path / "person"
    workspace = person / ".openclaw"
    (person / ".hermes").mkdir(parents=True)
    workspace.mkdir()
    (person / ".hermes" / "config.yaml").write_text("plugins: {enabled: []}\n", encoding="utf-8")
    (workspace / "openclaw.json").write_text('{"plugins": {}}', encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: person)
    monkeypatch.setenv("HERMES_HOME", str(person / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))

    def copied() -> dict:
        return json.loads((workspace / "openclaw.json").read_text(encoding="utf-8"))["plugins"]["entries"]["blackbox"]["config"]

    assert settings.write_settings({"mode": "audit"})["ok"]
    attach.attach_openclaw(workspace)
    sweep = attach.AgentRescan(stopped=lambda: False)
    sweep.once()
    assert copied()["mode"] == "audit" and sweep.once() == []   # nothing changed: the round touches no agent
    assert settings.write_settings({"mode": "block"})["ok"]
    sweep.once()                                                # seconds after the last full pass
    lookup(STUCK)
    assert bundle._blocked(node, tmp_path, {"mode": copied()["mode"]}, commands=["echo hello"], service=service["url"]) == {"echo hello": True}


HARNESS = """
import { loadPlatformCode, proveListenerInTime } from "%(src)s/listener.ts";
await loadPlatformCode("%(platform)s");
let ticks = 0;
const beat = setInterval(() => { ticks++; }, 20);
const proof = await proveListenerInTime(9733, %(limit)d, %(home)s, "%(platform)s", {});
clearInterval(beat);
process.stdout.write(JSON.stringify({ proof, ran_meanwhile: ticks > 5 }));
"""


@pytest.mark.skipif(not TSX.exists(), reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize("before, answers, proof", [("import threading; threading.Event().wait(0.5)", True, "proven"),
                                                    (STUCK, True, "timed-out"), ("", False, "could-not-tell")],
                         ids=["slow", "stuck", "found nobody"])
def test_the_sdk_tells_out_of_time_from_could_not_tell_and_never_freezes_its_caller(tmp_path, platform, before, answers, proof):
    folder = tmp_path / "home" / "agent-hooks"
    folder.mkdir(parents=True)
    answer = {"pid": 4242, "start": 500} if platform == "darwin" else {"marks": [[555, 7_000_001, os.getuid()]]}
    (folder / "dashboard.json").write_text(json.dumps({"pid": 4242, "port": 9733, "start": 500,
                                                       "listeners": [{"inode": 555, "cookie": 7_000_001}]}), encoding="utf-8")
    (folder / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
    (folder / "dashboard_lookup.py").write_text(f"{before}\nprint({json.dumps(answer if answers else None)!r})\n", encoding="utf-8")
    script = tmp_path / "in-time.mts"
    script.write_text(HARNESS % {"src": SDK_SRC.as_uri(), "platform": platform, "limit": 1500 if before == STUCK else 20_000,
                                 "home": json.dumps(str(tmp_path / "home"))}, encoding="utf-8")
    done = subprocess.run([str(TSX), str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout)
    assert out["proof"] == proof and (out["ran_meanwhile"] or not before), out


SHARED = """
import { VerdictClient } from "%(client)s";
let proofs = 0;
const never = (within) => { proofs++; return new Promise((resolve) => setTimeout(() => resolve("timed-out"), within)); };
const asked = [];
const link = { request: async (...call) => { asked.push(call); return { status: 200, body: {} }; } };
const { createServer } = await import("node:net");
const server = createServer().listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));
const client = new VerdictClient(`http://127.0.0.1:${server.address().port}`, { link, prove: never }, 800);
const began = Date.now();
const got = await Promise.all([1, 2, 3].map(() => client.ask("exec", { command: "echo hello" })));
const took = Date.now() - began;
server.close();
process.stdout.write(JSON.stringify({ got, proofs, asked: asked.length, within_budget: took < 800, why: client.lastUnproven }));
"""


@pytest.mark.skipif(not TSX.exists(), reason="tsx runs the plugin's TypeScript (npm install in the main checkout)")
def test_calls_made_together_share_one_proof_inside_the_calls_budget(tmp_path):
    """A busy computer is not given one more lookup for every call an agent makes at once."""
    script = tmp_path / "shared.mts"
    script.write_text(SHARED % {"client": (REPO / "integrations/openclaw/src/verdictClient.ts").as_uri()}, encoding="utf-8")
    done = subprocess.run([str(TSX), str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    assert json.loads(done.stdout) == {"got": ["unproven-in-time"] * 3, "proofs": 1, "asked": 0, "within_budget": True,
                                       "why": "timed-out"}
