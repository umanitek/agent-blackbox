"""One connection rule for every local caller of the dashboard (BB-PENDING-d11842; the engine SDK's connection rule).

Two kinds of caller, and nothing in between:

* **the person and Blackbox's own programs** may change protection. They carry the change token: a browser the
  person paired (its cookie, then ``GET /api/session``), or a Blackbox program outside the sandbox that reads it from
  the owner-only key file (``kernel.session_token``) both layers refuse to agents;
* **an agent, or the runtime it runs in** (a hook event, OpenClaw's verdict ask, the sandbox's go-between client),
  asks only about ITSELF and carries no token: any file it could read, the agent could read too. Each such endpoint
  names its caller from the connection's own process and decides for that agent; none can approve, answer or loosen
  anything (an answer waits at the approval gate for the companion app's signature or the person's password).

The bug this closes: OpenClaw's verdict ask took the token from ``/api/session``, which since the browser boundary
gives it to paired browsers only, so every verdict call was refused and OpenClaw fell back to its own older checks.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.browser_pairing

REPO = Path(__file__).resolve().parents[2]
TOKEN_ERROR = "missing or invalid session token"
AGENT_ASKS = ["/api/guard/verdict", "/api/guard/after"]
#: Changes only the person may make: each still needs the token.
PERSONS_CHANGES = ["/api/settings", "/api/shields/file-shield/api/permission-set",
                   "/api/shields/file-shield/api/permission-answer"]


@pytest.fixture
def bare_client(tmp_path, monkeypatch):
    """The real app, asked by THIS test process: a local program, not a browser."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from _blackbox_loader import load_blackbox

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    prompt = load_blackbox("approvals.system_prompt")
    monkeypatch.setattr(prompt, "ask", lambda *args, **kwargs: prompt.NOT_SHOWN)
    server = load_blackbox("dashboard.server")
    return TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops


@pytest.mark.parametrize("route", AGENT_ASKS)
def test_an_agents_verdict_ask_reaches_its_handler_without_the_token(bare_client, route):
    answer = bare_client.post(route, json={"tool_name": "exec", "args": {"command": "ls"}})
    assert answer.json().get("error") != TOKEN_ERROR, answer.text[:300]


@pytest.mark.parametrize("route", AGENT_ASKS)
def test_a_web_page_still_can_not_ask_for_a_verdict(bare_client, route):
    answer = bare_client.post(route, json={"tool_name": "exec", "args": {}}, headers={"Origin": "https://attacker.example"})
    assert answer.status_code == 403 and answer.json().get("error") == "forbidden origin"


@pytest.mark.parametrize("route", PERSONS_CHANGES)
def test_what_only_the_person_may_change_still_needs_the_token(bare_client, route):
    answer = bare_client.post(route, json={})
    assert answer.status_code == 403 and answer.json().get("error") == TOKEN_ERROR


def test_every_go_between_endpoint_is_reachable_without_the_token():
    """Drift guard (LES-137): every endpoint the sandbox's go-between client calls is one the boundary lets through."""
    from _blackbox_loader import load_blackbox
    gate = load_blackbox("dashboard.session_gate")
    sandbox = load_blackbox("shields.files.sandbox")
    names = {*sandbox.brokered.API_WRITES, *sandbox.packages.API_WRITES}
    assert names and all(f"/api/shields/file-shield/api/{name}" in gate.OPEN_CHANGES for name in names), \
        sorted(name for name in names if f"/api/shields/file-shield/api/{name}" not in gate.OPEN_CHANGES)


# -- the OpenClaw plugin's client ----------------------------------------------------------------------------------
#: The repository's own tsx (a worktree links the main checkout's node_modules, LES-289), else one on the PATH.
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
SDK_DIST = (REPO / "plugins/blackbox/sdk/typescript/dist/index.js").as_uri()
HARNESS = """
import { VerdictClient, LATE, UNREAD } from "%s";
import { BlackboxError, EngineNotRunning, EngineTimeout, EngineTooOld, NotFound } from "%s";
const ok = (body) => ({ status: 200, body });
const allow = { decision: "allow", checked: true, findings: [], message: "" };
const blocked = { decision: "block", checked: true, message: "stopped", findings: [
  { id: "f-1", category: "dependency", severity: "high", title: "bad", tier: "verified", matched: "left-pad", evidence: "e",
    tool: "exec", confirmed: true, kind: "malware", fields: { pattern: "p" }, blocking: true },
  { id: "f-2", category: "dependency", severity: "low", title: "meh", tier: "community", blocking: false }] };
// Each scenario: what the engine answers the call, then the plain call (the probe), as the SDK link gives them.
const scenarios = {
  allowed: [ok(allow)], blocked: [ok(blocked)],
  not_running: [new EngineNotRunning("down")], late: [new EngineTimeout("late")],
  too_large: [new BlackboxError("big", { status: 413, code: "too_large" })],
  this_call_broke: [new BlackboxError("x", { status: 500 }), ok(allow)],
  broken_for_every_call: [new BlackboxError("x", { status: 500 }), new BlackboxError("x", { status: 500 })],
  not_a_verdict: [ok({ nope: true }), ok(allow)],
  older_engine: [new NotFound("no v1", { status: 404, code: "not_found" })],
  too_old_engine: [new EngineTooOld("needs 1.10.0", { code: "engine_too_old" })],
  // BB-118: a released 1.9 engine (no engine.json; its gate's bare 403 on /api/v1) is asked on its old route; nothing
  // listening at all stays the plugin's own checks; a current engine's deliberate refusal is never sent there.
  nothing_listening: [new EngineNotRunning("down")],
  old_gate_403: [new BlackboxError("the engine answered 403", { status: 403, code: "scope_refused", enveloped: false })],
  refused_403: [new BlackboxError("not trusted", { status: 403, code: "agent_not_trusted", enveloped: true }),
                new BlackboxError("not trusted", { status: 403, code: "agent_not_trusted", enveloped: true })],
};
/** The scenarios where nothing listens on the old route either (its fetch is refused). */
const UNREACHABLE = new Set(["nothing_listening"]);
const out = {};
for (const [name, answers] of Object.entries(scenarios)) {
  const calls = [];
  const link = { request: async (method, path, options) => {
    calls.push({ method, path, body: options && options.body });
    const next = answers.shift();
    if (next instanceof Error) throw next;
    return next;
  } };
  const fetched = [];
  const fetchImpl = async (url) => { fetched.push(url);
    if (UNREACHABLE.has(name)) throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } });
    return new Response(JSON.stringify({ findings: [], blocked: [], decision: "", message: "" }), { status: 200 }); };
  // The listener's proof is test_blackbox_sdk_listener's subject; here it is fixed, so the policy reads the same on
  // Linux (where the real proof would read this machine's /proc) and elsewhere (LES-295).
  const prove = () => "unchecked";
  const got = await new VerdictClient("http://127.0.0.1:9700", { link, fetchImpl, prove }, 2000).ask("exec", { command: "npm i x" });
  out[name] = { got: got === LATE ? "LATE" : got === UNREAD ? "UNREAD" : got, calls, fetched };
}
process.stdout.write(JSON.stringify(out));
"""


@pytest.mark.skipif(TSX is None, reason="tsx runs the plugin's TypeScript (npm install in the main checkout)")
def test_openclaw_asks_v1_through_the_sdk_and_keeps_its_failure_policy(tmp_path):
    """OpenClaw's verdict client on the engine SDK (DEC-283), its policy unchanged (DEC-297): late, too large or this
    call's own failure → refused; broken for EVERY call → its own checks; an engine older than v1, or older than this
    SDK needs, or a released 1.9 (no engine.json, its gate's bare 403; BB-118) → asked on its old route; nothing
    listening at all → its own checks (null); a current engine's deliberate refusal (enveloped) → never the old route. It asks /api/v1/check, never /api/session, with no token (the
    SDK's agent connection reads no key)."""
    script = tmp_path / "harness.mts"
    script.write_text(HARNESS % ((REPO / "integrations/openclaw/src/verdictClient.ts").as_uri(), SDK_DIST), encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout)
    assert out["allowed"]["got"] == {"findings": [], "blocked": [], "decision": "", "message": ""}
    verdict = out["blocked"]["got"]
    assert (verdict["decision"], verdict["blocked"], verdict["message"]) == ("block", ["f-1"], "stopped")
    assert verdict["findings"][0] == {"identifier": "f-1", "category": "dependency", "severity": "high", "title": "bad",
                                      "tool_name": "exec", "matched": "left-pad", "evidence": "e", "confirmed": True,
                                      "source": "public", "kind": "malware", "fields": {"pattern": "p"}}
    assert verdict["findings"][1]["source"] == "community"
    assert {name: out[name]["got"] for name in ("nothing_listening", "late", "too_large", "this_call_broke",
                                                "broken_for_every_call", "not_a_verdict", "refused_403")} == {
        "nothing_listening": None, "late": "LATE", "too_large": "UNREAD", "this_call_broke": "UNREAD",
        "broken_for_every_call": None, "not_a_verdict": "UNREAD", "refused_403": None}
    old_route = ["http://127.0.0.1:9700/api/guard/verdict"]
    for name in ("not_running", "old_gate_403"):   # BB-118: the installed 1.9 engine still judges the call
        assert (out[name]["fetched"], out[name]["got"]) == (old_route, out["allowed"]["got"]), name
    assert out["nothing_listening"]["fetched"] == old_route   # asked, nothing there: its own checks
    assert out["refused_403"]["fetched"] == []                # a deliberate refusal is never sent to the old route
    assert out["older_engine"]["fetched"] == ["http://127.0.0.1:9700/api/guard/verdict"]
    # The Linux live proof (HIGH): an engine older than this SDK needs is asked on its old route, never refused outright
    assert out["too_old_engine"]["fetched"] == ["http://127.0.0.1:9700/api/guard/verdict"]
    assert out["too_old_engine"]["got"] == {"findings": [], "blocked": [], "decision": "", "message": ""}
    paths = {call["path"] for result in out.values() for call in result["calls"]}
    assert paths == {"/api/v1/check"} and all("session" not in url for result in out.values() for url in result["fetched"])
    assert out["this_call_broke"]["calls"][1]["body"] == {"tool": "exec", "args": {"command": "ls"}}   # the probe


def test_the_sandboxs_go_between_client_never_reads_the_session(monkeypatch):
    """The client runs INSIDE the agent's sandbox: it holds no token and asks for none (one connection rule)."""
    from plugins.blackbox.shields.files.sandbox.packages import client
    read: list[str] = []
    monkeypatch.setattr(client, "_read", lambda url, path, token="": (read.append(path), (200, {"lines": [], "done": True, "exit": 0}))[1])
    monkeypatch.setattr(client, "_ask", lambda url, path, token, body: (200, {"job": "j1"}))
    assert client.main(["brew-client.py", "http://127.0.0.1:9", "--action", "open-link", "https://example.org"]) == 0
    assert "/api/session" not in read and read, read


# -- security review of 49d4df3285 (V1-V3, V6): a token-free ask judges, and does nothing else -----------------------
# V1: a verdict ask ran effects.before(cwd), which retook a repository's git-settings snapshot, so any local caller could
# turn a key planted during a call into a reported, never-taken-back "outside change" (DEC-218). V2: an after-ask took
# back keys in any repository the body named, and read files outside the caller's folder. V3: the routes did not name
# their caller from the connection. Now the caller is the connection's process, its folder is that process's own (the
# body may only narrow it), and the git-settings effects never run for a token-free ask.

def _asker(monkeypatch, agent="codex", cwd=""):
    from _blackbox_loader import load_blackbox
    gate, hooks = load_blackbox("dashboard.session_gate"), load_blackbox("agent_hooks")
    monkeypatch.setattr(gate, "asker_of", lambda request: hooks.Asker(4242, "/usr/bin/agent", "", agent, cwd=cwd))


@pytest.mark.parametrize("route", AGENT_ASKS)
def test_a_token_free_ask_never_runs_the_git_settings_effects(bare_client, monkeypatch, route):
    from _blackbox_loader import load_blackbox
    effects, ran = load_blackbox("guard.effects"), []
    monkeypatch.setattr(effects, "before", lambda *args, **kwargs: ran.append("before") or {})
    monkeypatch.setattr(effects, "after", lambda *args, **kwargs: ran.append("after") or [])
    _asker(monkeypatch)
    answer = bare_client.post(route, json={"tool_name": "exec", "args": {"command": "git status"}, "cwd": "/tmp"})
    assert answer.status_code == 200 and ran == [], (answer.text[:200], ran)


@pytest.mark.parametrize("route, judge", [("/api/guard/verdict", "tool_call_verdict"), ("/api/guard/after", "after_tool_call_verdict")])
def test_the_caller_and_its_folder_come_from_the_connection_never_the_body(bare_client, monkeypatch, tmp_path, route, judge):
    from _blackbox_loader import load_blackbox
    guard, seen = load_blackbox("guard"), []
    monkeypatch.setattr(guard, judge, lambda **call: seen.append(call) or {"findings": [], "blocked": [], "decision": "", "message": "",
                                                                             "notes": []})
    own = tmp_path / "work"
    (own / "sub").mkdir(parents=True)
    _asker(monkeypatch, agent="codex", cwd=str(own))
    for cwd, expected in ((str(own / "sub"), str(own / "sub")), ("/etc", str(own)), ("", str(own))):
        bare_client.post(route, json={"tool_name": "exec", "args": {}, "cwd": cwd, "agent": "claude-code", "pid": 1})
        call = seen.pop()
        assert call.get("agent") == "codex" and call["cwd"] == expected and call.get("act") is False, call
    _asker(monkeypatch, agent="", cwd="")   # nobody Blackbox can name: no folder at all
    bare_client.post(route, json={"tool_name": "exec", "args": {}, "cwd": str(own)})
    assert seen.pop()["cwd"] == ""


def test_no_token_free_route_changes_a_setting_whatever_its_body_asks(bare_client, monkeypatch):
    """V6: every route the boundary lets through without the token is sent a body that asks to loosen protection; the
    person's settings are never written."""
    from _blackbox_loader import load_blackbox
    gate, settings, written = load_blackbox("dashboard.session_gate"), load_blackbox("kernel.settings"), []
    monkeypatch.setattr(settings, "_persist", lambda updates: written.append(updates) or True)
    loosening = {"mode": "audit", "agent_sandbox": {"permissions": [{"permission": "internet", "mode": "allow"}]},
                 "shields": {"file-shield": {"enabled": False}}, "permission": "internet", "choice": "all", "id": "x",
                 "tool_name": "exec", "args": {}, "argv": ["--version"]}
    for route in sorted(gate.OPEN_CHANGES):
        bare_client.post(route, json=loosening)
    assert written == []
