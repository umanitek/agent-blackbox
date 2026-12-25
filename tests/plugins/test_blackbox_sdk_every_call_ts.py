"""Every engine SDK call of the TypeScript client, made on the TypeScript FakeEngine: the twin of
``test_blackbox_sdk_every_call`` (read it for what each property means and why). Driven from the same table
(``plugins/blackbox/sdk/placement.json``), the calls camel-cased.

One script makes every call for every property on one FakeEngine and prints what each did; each property is then one
test per call here, so a failure names the call.

The client checks the type only of what it transforms itself (``src/arguments.ts``: a mapping it walks, a list it
joins, a switch it reads), and only those are held here; every other argument goes to the engine as given, and
``test_blackbox_sdk_every_call_real_ts`` proves on the real engine that each one given wrong is refused.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from tests.plugins._blackbox_every_call import AGENT_CALLS, CALLS, NOT_MADE, QUICK_TS, REPO, ROUTE, SDK, camel

from blackbox import models
from blackbox.testing.serving import plain

TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
pytestmark = pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
MADE = sorted(set(CALLS) - NOT_MADE)
RESUMES = {"events.stream"}   # as the Python twin: a stream rides out an engine that is away or late


def _not_served() -> frozenset[str]:
    """The operations the TypeScript FakeEngine does not serve: its own ``NOT_SERVED``, read from testing.ts (none when
    tsx is missing, and then every test here skips)."""
    if TSX is None:
        return frozenset()
    with tempfile.TemporaryDirectory() as folder:
        script = Path(folder) / "not_served.mts"
        script.write_text(f'import {{ NOT_SERVED }} from "{(SDK / "typescript" / "src" / "testing.ts").as_uri()}";\n'
                          "process.stdout.write(JSON.stringify(Object.keys(NOT_SERVED)));\n", encoding="utf-8")
        done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=60, check=True)
    return frozenset(json.loads(done.stdout))


NOT_SERVED = _not_served()
SERVED = [path for path in MADE if CALLS[path]["op"] not in NOT_SERVED]
OWNER_ONLY = [path for path in MADE if path not in AGENT_CALLS]
HOLDABLE = [path for path in SERVED if ROUTE[CALLS[path]["op"]].may_hold]
#: The finding the fake holds: the Python twin's, every field as the record has it (the TypeScript decoder requires them).
FINDING = plain(models.Finding(id="f-1", title="a finding"))
SESSION = "claude-code:0000000000000001"
#: A list, a mapping or a switch the TypeScript client builds the request from, given the wrong type (by a JavaScript
#: caller): (call, parameter, the call's whole arguments). The rest go to the engine as given, and it judges them.
WRONG = {f"{path}-{parameter}-{n}": (path, parameter, args) for n, (path, parameter, args) in enumerate([
    ("shields.set_settings", "values", ["network", {"values": "a-word"}]),
    ("shields.set_settings", "values", ["network", {"values": ["a", "list"]}]),
    ("shields.set_settings", "values", ["network", {"values": {"names": "a-word"}}]),
    ("shields.set_settings", "removeUnreadable", ["network", {"removeUnreadable": "a-word"}]),
    ("agents.sessions.kept_prompts", "entries", [SESSION, "a-word"]),
    ("agents.sessions.kept_prompts", "entries", [SESSION, [None]]),
    ("protection.set", "stopped", [{"stopped": "yes"}]),
    ("approvals.answer", "approve", ["1", {"approve": "yes", "proof": "a-proof"}]),
    ("shields.network.posture.set_tamper_guard", "on", [{"on": "yes"}]),
])}

HARNESS = r"""
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as net from "node:net";
import { connect, EngineNotRunning, EngineConnectionLost, EngineStarting, EngineTimeout, NotAuthorized,
         ScopeRefused, BlackboxError } from "%(src)s/index.ts";
import { FakeEngine } from "%(src)s/testing.ts";
import { Change, op as opTarget } from "%(src)s/namespaces.ts";
const table = %(table)s, quick = %(quick)s, routes = %(routes)s, agentOnly = new Set(%(agent_only)s);
const SESSION = "claude-code:0000000000000001";
const IDS = { "findings.get": ["f-1"], "agents.sessions.get": [SESSION], "agents.sessions.actions": [SESSION],
              "jobs.get": ["job-1"], "jobs.watch": ["job-1"], "jobs.wait": ["job-1"], "agents.process": [4242] };
const camel = (p) => p.split(".").map((part) => part.replace(/_([a-z])/g, (_, c) => c.toUpperCase())).join(".");
const fake = await FakeEngine.start();
fake.addFinding(%(finding)s);
fake.scriptJob("job-1", [{ id: "job-1", kind: "sync", state: "done" }]);
const out = { reach: {}, unserved: {}, scope: {}, held: {}, starting: {}, gone: {}, slow: {}, wrong: {}, agentDown: {} };
const name = (error) => error?.constructor?.name ?? String(error);

async function entryArgs(p, target) {
  const entry = table.calls[p];
  let args = JSON.parse(JSON.stringify(entry.ts ?? entry.args ?? []));
  if (IDS[p]) args = [...IDS[p], ...args.slice(IDS[p].length)];
  if (p === "approvals.get") {
    fake.holdChanges = true;
    const held = await (await fake.connect()).shields.files.remove(`~/Private/${Math.random().toString(16).slice(2, 10)}`);
    fake.holdChanges = false;
    args = [held.approval.id];
  }
  while (args.length < target.length) args.push("x");
  if (quick[p]) {
    const last = args[args.length - 1];
    if (last && typeof last === "object" && !Array.isArray(last)) Object.assign(last, quick[p]); else args.push({ ...quick[p] });
  }
  return args;
}
function at(client, p) {
  let owner = client, target = client;
  for (const part of camel(p).split(".")) { owner = target; target = target?.[part]; }
  return [owner, target];
}
async function make(client, p, ready = null) {
  const [owner, target] = at(client, p);
  if (typeof target !== "function") throw new Error("missing " + p);
  const answer = target.apply(owner, ready ?? await entryArgs(p, target));
  if (answer && typeof answer[Symbol.asyncIterator] === "function") {
    const iterator = answer[Symbol.asyncIterator]();
    try { return (await iterator.next()).value; } finally { await iterator.return?.(); }
  }
  return await answer;
}
const own = (p) => agentOnly.has(p) ? fake.connect({ asAgent: true }) : fake.connect();

for (const [id, p, parameter, args] of %(wrong)s) {
  const calls = fake.calls.length;
  let error = "none";
  try { await make(await own(p), p, args); } catch (failed) { error = name(failed) + ": " + failed?.message; }
  out.wrong[id] = { error, named: error.includes(parameter), sent: fake.calls.slice(calls).some(([o]) => o === table.calls[p].op) };
}
for (const p of %(served)s) {
  const calls = fake.calls.length;
  try {
    if (p === "events.stream") fake.emit("finding", "f-1", "a finding");
    const answer = await make(await own(p), p);
    const change = answer instanceof Change, value = change ? answer.value : answer;
    const page = value && typeof value === "object" && Array.isArray(value.items) && "nextCursor" in value;
    out.reach[p] = { ops: fake.calls.slice(calls).map(([o]) => o), applied: change ? answer.applied : null,
                     kind: page ? "page" : (value && typeof value === "object" ? "record" : typeof value) };
  } catch (error) { out.reach[p] = { error: name(error) + ": " + error?.message }; }
}
for (const p of %(unserved)s) {
  try { await make(await fake.connect(), p); out.unserved[p] = "answered"; } catch (error) { out.unserved[p] = error?.code ?? name(error); }
}
const keylessHome = fs.mkdtempSync(path.join(os.tmpdir(), "bb-keyless-"));
fs.copyFileSync(path.join(fake.home, "engine.json"), path.join(keylessHome, "engine.json"));
for (const p of %(owner_only)s) {
  const route = routes[table.calls[p].op];
  const target = opTarget(table.calls[p].op, route.path.includes("{id}") ? "x" : undefined);
  let raw = "sent";
  try { await (await fake.connect({ asAgent: true })).request(target.method, target.path, route.method === "POST" ? { body: {} } : {}); }
  catch (error) { raw = error instanceof ScopeRefused || error instanceof NotAuthorized ? "refused" : name(error); }
  const keyless = await connect({ home: keylessHome });
  const calls = fake.calls.length;
  let own_ = "answered";
  try { await make(keyless, p); } catch (error) { own_ = error instanceof NotAuthorized ? "refused" : name(error); }
  out.scope[p] = { raw, scope: keyless.scope, own: own_, sent: fake.calls.slice(calls).some(([o]) => o === table.calls[p].op) };
}
for (const p of %(holdable)s) {
  try {
    fake.holdChanges = true;
    const held = await make(await fake.connect(), p);
    fake.holdChanges = false;
    const was = { applied: held.applied, approval: !!held.approval };
    fake.approve(held.approval.id);
    const done = await held.wait({ timeoutMs: 5000, pollMs: 50 });
    out.held[p] = { ...was, after: done.applied };
  } catch (error) { fake.holdChanges = false; out.held[p] = { error: name(error) + ": " + error?.message }; }
}
for (const p of %(made)s) {
  const client = await connect({ home: fake.home, readRetries: 0, asAgent: agentOnly.has(p) });
  const ready = await entryArgs(p, at(client, p)[1]);   // before the engine turns to starting (approvals.get makes a change)
  fake.failNext(table.calls[p].op, 1, 503, null, "engine_starting");
  try { await make(client, p, ready); out.starting[p] = "answered"; } catch (error) { out.starting[p] = name(error); }
}
const free = await new Promise((done) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const port = s.address().port; s.close(() => done(port)); }); });
const goneHome = fs.mkdtempSync(path.join(os.tmpdir(), "bb-gone-"));
fs.writeFileSync(path.join(goneHome, "engine.json"), JSON.stringify({ ...JSON.parse(fs.readFileSync(path.join(fake.home, "engine.json"), "utf8")), port: free }));
fs.copyFileSync(path.join(fake.home, "dashboard-change.key"), path.join(goneHome, "dashboard-change.key"));   // gone, not keyless
fs.chmodSync(path.join(goneHome, "dashboard-change.key"), 0o600);
for (const p of %(not_resuming)s) {
  const client = await connect({ home: goneHome, readRetries: 0, asAgent: agentOnly.has(p) });
  try { await make(client, p); out.gone[p] = "answered"; } catch (error) { out.gone[p] = name(error); }
}
for (const asAgent of [false, true]) {
  for (const onUnavailable of ["allow", "block"]) {
    const key = (asAgent ? "agent" : "owner") + "-" + onUnavailable;
    try {
      const client = await connect({ home: goneHome, readRetries: 0, asAgent });
      const verdict = await client.agent("my-bot", { onUnavailable }).check("exec", { command: "ls" });
      out.agentDown[key] = { decision: verdict.decision, checked: verdict.checked, reason: verdict.reason };
    } catch (error) { out.agentDown[key] = { raised: name(error) + ": " + error?.message }; }
  }
}
const dispatch = fake.dispatch;
for (const p of %(not_resuming)s) {
  const client = await connect({ home: fake.home, readRetries: 0, timeoutMs: 300, asAgent: agentOnly.has(p) });
  const ready = await entryArgs(p, at(client, p)[1]);   // before the engine turns slow
  fake.dispatch = async function (method, raw, ...rest) {
    if (!raw.startsWith("/api/v1/health")) await new Promise((done) => setTimeout(done, 1500));
    return dispatch.call(this, method, raw, ...rest);
  };
  const started = Date.now();
  try { await make(client, p, ready); out.slow[p] = { error: "answered" }; }
  catch (error) { out.slow[p] = { error: name(error), ms: Date.now() - started }; }
  fake.dispatch = dispatch;
}
await fake.close();
process.stdout.write(JSON.stringify(out));
"""


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    routes = {op: {"path": route.path, "method": route.method} for op, route in ROUTE.items()}
    agent_only = [path for path in MADE if "owner" not in ROUTE[CALLS[path]["op"]].scopes]
    script = tmp_path_factory.mktemp("every-call") / "every_call.mts"
    script.write_text(HARNESS % {
        "src": (SDK / "typescript" / "src").as_uri(), "table": json.dumps({"calls": CALLS}), "quick": json.dumps(QUICK_TS),
        "routes": json.dumps(routes), "agent_only": json.dumps(agent_only), "served": json.dumps(SERVED),
        "unserved": json.dumps(sorted(set(MADE) - set(SERVED))), "owner_only": json.dumps(OWNER_ONLY),
        "holdable": json.dumps(HOLDABLE), "made": json.dumps(MADE), "finding": json.dumps(FINDING),
        "not_resuming": json.dumps(sorted(set(MADE) - RESUMES)),
        "wrong": json.dumps([[case_id, *case] for case_id, case in WRONG.items()])}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=280, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@pytest.mark.parametrize("path", SERVED)
def test_each_typescript_call_reaches_its_operation_and_decodes_its_answer(path, made):
    seen, route = made["reach"][path], ROUTE[CALLS[path]["op"]]
    assert "error" not in seen, (camel(path), seen)
    assert CALLS[path]["op"] in seen["ops"], (camel(path), seen)
    assert seen["applied"] in (None, True), (camel(path), seen)
    assert seen["kind"] == ("page" if route.many and path not in ("events.stream", "jobs.watch") else "record"), \
        (camel(path), seen)


@pytest.mark.parametrize("path", sorted(set(MADE) - set(SERVED)))
def test_a_typescript_call_the_fake_does_not_serve_gets_the_typed_error(path, made):
    assert made["unserved"][path] == "internal", (camel(path), made["unserved"][path])


@pytest.mark.parametrize("path", OWNER_ONLY)
def test_an_owner_only_typescript_call_is_refused_to_an_agent_by_the_engine_and_by_the_client(path, made):
    assert made["scope"][path] == {"raw": "refused", "scope": "agent", "own": "refused", "sent": False}, \
        (camel(path), made["scope"][path])


@pytest.mark.parametrize("path", HOLDABLE)
def test_a_typescript_change_the_engine_holds_waits_for_the_person_and_then_applies(path, made):
    assert made["held"][path] == {"applied": False, "approval": True, "after": True}, (camel(path), made["held"][path])


@pytest.mark.parametrize("path", MADE)
def test_a_typescript_call_on_an_engine_still_starting_gets_engine_starting(path, made):
    assert made["starting"][path] == "EngineStarting", (camel(path), made["starting"][path])


@pytest.mark.parametrize("path", sorted(set(MADE) - RESUMES))
def test_a_typescript_call_on_an_engine_that_is_gone_gets_engine_not_running(path, made):
    assert made["gone"][path] == "EngineNotRunning", (camel(path), made["gone"][path])


@pytest.mark.parametrize("path", sorted(set(MADE) - RESUMES))
def test_a_typescript_call_on_an_engine_too_slow_gets_engine_timeout_in_time(path, made):
    seen = made["slow"][path]
    assert seen["error"] == "EngineTimeout" and seen["ms"] < 1400, (camel(path), seen)


@pytest.mark.parametrize("case", sorted(WRONG))
def test_a_typescript_list_mapping_or_switch_of_the_wrong_type_is_refused_before_anything_is_sent(case, made):
    """The Python twin's: a word is never walked letter by letter as a mapping, "yes" is never read as false."""
    assert made["wrong"][case] == {"error": made["wrong"][case]["error"], "named": True, "sent": False}, made["wrong"][case]
    assert made["wrong"][case]["error"].startswith("TypeError"), made["wrong"][case]


@pytest.mark.parametrize("case", ["owner-allow", "owner-block", "agent-allow", "agent-block"])
def test_a_typescript_agents_check_with_the_engine_down_answers_its_unchecked_verdict_and_never_raises(case, made):
    """The Python twin's: fail-open by default, closed with onUnavailable "block", never a throw."""
    assert made["agentDown"][case] == {"decision": case.split("-")[1], "checked": False, "reason": "engine_not_running"}, \
        made["agentDown"][case]
