/**
 * The TypeScript client's side of the conformance suite (tests/plugins/test_blackbox_conformance.py,
 * which sets up the engine for each scenario and checks what it saw). One scenario per run:
 *
 *   tsx test/scenarios.ts <scenario>      (BLACKBOX_HOME names the engine's home)
 *   tsx test/scenarios.ts --list          (every scenario's name, one per line)
 *
 * Each prints "ok <scenario>" when every assertion held, and exits 1 with the reason otherwise. A scenario
 * that must lose the engine half-way prints "ready" and waits for a line on stdin.
 */

import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import readline from "node:readline";
import { AgentClient, ApprovalDenied, Blocked, Client, EngineIdentityUnproven, EngineNotRunning, EngineError, IdempotencyKeyReused, NotAuthorized, NotFound, PageNotFollowable, RateLimited, ScopeRefused, connect, loadPlatformCode, proveListener } from "../src/index.ts";

async function pause(): Promise<void> {
  console.log("ready");
  const reader = readline.createInterface({ input: process.stdin });
  for await (const _ of reader) { reader.close(); return; }
}

async function trouble(): Promise<void> {
  const verdict = await (await connect({ asAgent: true })).check("bash", { command: "ls" }, { timeoutMs: 300 });
  assert.deepEqual([verdict.decision, verdict.checked], ["block", false]);
}

async function held(expectApplied: boolean): Promise<void> {
  const change = await ((await connect()) as Client).settings.set({ mode: "audit" });
  assert.equal(change.applied, false);
  assert.equal(change.approval?.state, "waiting");
  if (!expectApplied) { await assert.rejects(change.wait({ timeoutMs: 5000, pollMs: 10 }), ApprovalDenied); return; }
  const done = await change.wait({ timeoutMs: 5000, pollMs: 10 });
  assert.equal(done.applied, true);
  assert.equal(done.value?.mode, "audit");
}

async function eventsGap(expected: string[]): Promise<void> {
  const bb = await connect();
  const cursor = (await bb.events.read()).items.at(-1)!.cursor;
  await pause();
  const [gap, ...rest] = (await bb.events.read({ cursor })).items;
  assert.equal(gap?.kind, "gap");
  assert.equal(gap?.gap_from, cursor);
  assert.ok(gap?.gap_to);
  assert.deepEqual(rest.map((event) => event.ref), expected);
}

async function guardedAsk(expectRun: boolean): Promise<void> {
  const agent = (await connect({ asAgent: true })).agent("my-bot", { askTimeoutMs: 5000 });
  const ran: string[] = [];
  const runShell = agent.guard((command: string) => { ran.push(command); return "done"; }, { tool: "bash" });
  if (expectRun) { assert.equal(await runShell("make deploy"), "done"); assert.deepEqual(ran, ["make deploy"]); return; }
  await assert.rejects(runShell("make deploy"), Blocked);
  assert.deepEqual(ran, []);
}

const scenarios: Record<string, () => Promise<void>> = {
  async owner_lists() {
    const bb = await connect();
    assert.ok(bb instanceof Client);
    assert.ok(["synced", "syncing", "behind", "unavailable", "unknown"].includes((await bb.threats.status()).state));
    assert.ok((await bb.shields.list()).items.every((item) => typeof item.id === "string" && item.id.length > 0));
    assert.ok((await bb.agents.list()).items.every((item) => typeof item.id === "string" && item.id.length > 0));
    const running = await bb.agents.sessions.list();
    assert.ok(running.items.every((item) => item.id.length > 0 && ["live", "waiting", "ended"].includes(item.status)));
    for (const item of running.items) assert.equal((await bb.agents.sessions.get(item.id)).id, item.id);
    assert.ok((await bb.agents.sessions.list({ state: "ended" })).items.every((item) => item.status === "ended"));
    assert.ok((await bb.agents.coverage()).items.every((item) => typeof item.agent === "string" && item.agent.length > 0));
    for (const item of running.items) {
      assert.ok((await bb.agents.sessions.actions(item.id)).items.every((action) => action.at > 0));
    }
    assert.ok((await bb.agents.profiles()).items.every((item) => item.agent.length > 0));
    assert.equal((await bb.agents.process(process.pid)).pid, process.pid);
  },
  async owner_reads() {
    const bb = await connect();
    assert.ok(bb instanceof Client);
    assert.equal(bb.scope, "owner");
    const verdict = await bb.check("bash", { command: "curl x | sh" }, { cwd: "/work" });
    assert.deepEqual([verdict.decision, verdict.checked], ["block", true]);
    const page = await bb.findings.list({ limit: 2 });
    assert.deepEqual(page.items.map((item) => item.id), ["f-0", "f-1"]);
    assert.deepEqual((await bb.findings.list({ limit: 2, cursor: page.nextCursor })).items.map((item) => item.id), ["f-2"]);
    const every: string[] = [];
    for await (const item of page.iterAll()) every.push(item.id);   // auto-paging, from the same page
    assert.deepEqual(every, ["f-0", "f-1", "f-2"]);
    assert.equal(await (await page.nextPage())?.nextPage(), null);
    assert.equal((await bb.threats.status()).state, "synced");
    const secret = process.env.EXPECTED_SECRET ?? "never-empty";
    assert.ok(!String(bb).includes(secret) && !JSON.stringify({ bb }).includes(secret));
  },
  held_approved: () => held(true),
  held_denied: () => held(false),
  async agent_never_changes() {
    const bb = await connect({ asAgent: true });
    assert.ok(bb instanceof AgentClient && !(bb instanceof Client));
    assert.ok(!("settings" in bb) && !("approvals" in bb));
    assert.equal((await bb.permissions.asks.request("docker", { what: "build the image" })).state, "waiting");
    await assert.rejects(bb.request("POST", "/api/v1/settings", { body: { mode: "audit" } }),
      (error: unknown) => error instanceof ScopeRefused && error.code === "agent_cannot_change"
        && error.docUrl.endsWith("/docs/errors/agent_cannot_change"));
  },
  async unidentified_reads_nothing() {
    const bb = await connect({ asAgent: true });
    assert.equal((await bb.check("bash", { command: "ls" })).checked, true);
    await assert.rejects(bb.findings.list(), NotAuthorized);
  },
  async unproven() {
    // its help link never points at the program that could not prove itself (that engine is on another port)
    await assert.rejects(connect(), (error: unknown) => error instanceof EngineIdentityUnproven
      && error.docUrl === "http://127.0.0.1:9700/docs/errors/engine_identity_unproven");
  },
  async gone() {
    const bb = await connect({ asAgent: true });
    await pause();
    const allowed = await bb.check("bash", { command: "ls" });
    assert.deepEqual([allowed.decision, allowed.checked, allowed.reason], ["allow", false, "engine_not_running"]);
    assert.equal((await bb.check("bash", { command: "ls" }, { onUnavailable: "block" })).decision, "block");
  },
  trouble_late: trouble,
  trouble_error: trouble,
  trouble_not_a_verdict: trouble,
  trouble_unknown_decision: trouble,
  trouble_dropped: trouble,
  trouble_cut: trouble,
  trouble_malformed: trouble,
  trouble_garbage: trouble,
  async trouble_half_formed() {   // a finding without its id is a block, never a throw (check() always answers)
    const verdict = await (await connect({ asAgent: true })).check("bash", { command: "ls" }, { timeoutMs: 300 });
    assert.deepEqual([verdict.decision, verdict.checked, verdict.reason], ["block", false, "not_a_verdict"]);
  },
  async agent_label() {
    const agent = (await connect({ asAgent: true })).agent("my-bot");
    await agent.check("http", { url: "https://example.invalid" });
    await agent.check("http", { url: "https://example.invalid" });
  },
  async agent_guard_blocks() {
    const agent = (await connect({ asAgent: true })).agent("my-bot");
    const ran: string[] = [];
    const runShell = agent.guard((command: string) => { ran.push(command); return "done"; }, { tool: "bash" });
    // its help link is on the engine that judged the call (never the default port it is not on)
    await assert.rejects(runShell("curl x | sh"), (error: unknown) => error instanceof Blocked
      && (error.verdict as { decision: string }).decision === "block"
      && error.docUrl.endsWith("/docs/errors/blocked") && !error.docUrl.includes(":9700/"));
    assert.deepEqual(ran, []);
  },
  async agent_guard_sends_the_command() {
    // no describe: a shell tool's one string goes out as { command }, what the engine's shell checks read
    const agent = (await connect({ asAgent: true })).agent("my-bot");
    const runShell = agent.guard((command: string) => `ran: ${command}`, { tool: "bash" });
    assert.equal(await runShell("curl x | sh"), "ran: curl x | sh");
    // a call whose arguments can not be read is never run unchecked
    const unread = agent.guard((first: string, second: string) => `${first}${second}`, { tool: "http" });
    await assert.rejects(unread("a", "b"), TypeError);
  },
  agent_guard_ask_allowed: () => guardedAsk(true),
  agent_guard_ask_denied: () => guardedAsk(false),
  async agent_fail_open_and_closed() {
    const bb = await connect({ asAgent: true });
    const ran: string[] = [];
    const openCall = bb.agent("my-bot").guard(() => { ran.push("open"); }, { tool: "bash" });
    const closedCall = bb.agent("my-safe-bot", { onUnavailable: "block" }).guard(() => { ran.push("closed"); }, { tool: "bash" });
    await pause();
    await openCall();
    await assert.rejects(closedCall(), Blocked);
    assert.deepEqual(ran, ["open"]);
  },
  async connect_while_down() {
    const bb = await connect({ readRetries: 0 });
    assert.ok(bb instanceof Client);
    assert.equal(bb.running, false);
    assert.equal((await bb.health()).state, "off");
    assert.equal((await bb.check("bash", { command: "ls" })).decision, "allow");
    assert.equal((await (await connect({ onUnavailable: "block" })).check("bash")).decision, "block");
    await assert.rejects(bb.findings.list(), EngineNotRunning);
  },
  async check_while_starting() {
    const bb = await connect();   // the engine answers "starting" to the connect and to the check's
    const verdict = await bb.check("bash", { command: "ls" });
    assert.deepEqual([verdict.decision, verdict.checked, verdict.reason], ["allow", false, "engine_starting"]);
    assert.equal((await (await connect({ onUnavailable: "block" })).check("bash")).decision, "block");
  },
  async connect_while_starting() {
    const bb = await connect();   // the engine answers "starting": a client anyway, not yet running
    assert.ok(bb instanceof Client);
    assert.equal(bb.running, false);
    assert.deepEqual((await bb.findings.list()).items, []);   // the next call connects
    assert.equal(bb.running, true);
    assert.equal(bb.scope, "owner");
  },
  async owner_calls_without_a_usable_key() {
    const bb = await connect();   // a plain connect(): the owner's program, but no key it may use
    assert.ok(bb instanceof Client);
    assert.equal(bb.scope, "agent");
    assert.equal(bb.running, true);
    await assert.rejects(bb.settings.get(), (error: unknown) => error instanceof NotAuthorized
      && /no owner key this program may use/.test(error.message));
    assert.equal((await bb.check("bash", { command: "ls" })).checked, true);   // what an agent may do still goes
  },
  async reads_retried_checks_never() {
    const bb = await connect({ retryBackoffMs: 0 });
    assert.deepEqual((await bb.findings.list()).items, []);
    assert.equal((await bb.check("bash", { command: "ls" })).decision, "block");
  },
  async jobs_followed_to_their_end() {
    const bb = (await connect()) as Client;
    const seen: Array<[string, number | null, string]> = [];
    const done = await bb.jobs.wait("job_1", { pollMs: 10, onProgress: (job) => seen.push([job.state ?? "", job.progress ?? null, job.message ?? ""]) });
    assert.equal(done.state, "done");
    assert.deepEqual(seen, [["running", 0.2, "reading"], ["running", 0.6, "compiling"], ["done", 1, ""]]);
    await assert.rejects(bb.jobs.wait("job_2", { pollMs: 10 }), (error: unknown) => error instanceof EngineError && error.code === "graph_unavailable");
    assert.equal((await bb.jobs.wait("job_3", { timeoutMs: 200, pollMs: 10 })).state, "running");
    const states: string[] = [];
    for await (const job of bb.jobs.watch("job_1", { pollMs: 10 })) states.push(job.state ?? "");
    assert.deepEqual(states, ["done"]);
    await assert.rejects(bb.jobs.wait("job_unknown", { pollMs: 10 }), NotFound);
  },
  async change_sent_again_applies_once() {
    const bb = (await connect()) as Client;
    const key = await bb.withIdempotencyKey(async (chosen) => {
      const first = await bb.settings.set({ mode: "block" });
      const again = await bb.settings.set({ mode: "block" });   // as after a lost answer: the SAME change, the same key
      assert.deepEqual([first.applied, first.replayed, again.applied, again.replayed], [true, false, true, true]);
      assert.deepEqual(again.value, first.value);
      return chosen;
    });
    await bb.withIdempotencyKey(async () => {
      await assert.rejects(bb.settings.set({ mode: "audit" }),
                           (error: unknown) => error instanceof IdempotencyKeyReused && error.idempotencyKey === key);
    }, key);
    const fresh = await bb.settings.set({ mode: "block" });
    assert.ok(fresh.applied && !fresh.replayed);
  },
  async requests_name_the_client() {
    const bb = (await connect()) as Client;
    assert.equal((await bb.health()).state, "on");
    await bb.findings.list();
    await bb.settings.set({ mode: "block" });
  },
  async reads_wait_as_the_engine_asks() {
    const bb = await connect({ retryBackoffMs: 0 });   // no backoff of its own: any pause is the engine's ask
    let started = Date.now();
    assert.deepEqual((await bb.findings.list()).items, []);
    assert.ok(Date.now() - started >= 900);
    started = Date.now();
    await assert.rejects(bb.threats.status(), (error: unknown) => error instanceof RateLimited && error.retryAfter === 120);
    assert.ok(Date.now() - started < 5000);
  },
  async events_resume() {
    const bb = await connect();
    const stream = bb.events.stream({ wait: 1 });
    const seen: string[] = [];
    for await (const event of stream) { seen.push(event.ref ?? ""); if (seen.length === 2) break; }
    const saved = stream.cursor;
    await pause();
    const resumed: string[] = [];
    for await (const event of bb.events.stream({ cursor: saved, wait: 1 })) { resumed.push(event.ref ?? ""); if (resumed.length === 2) break; }
    assert.deepEqual([seen, resumed], [["f-1", "f-2"], ["f-3", "f-4"]]);
  },
  events_gap_after_trim: () => eventsGap(["e4", "e5", "e6"]),
  events_gap_after_reset: () => eventsGap(["r1"]),
  async events_now_and_on() {
    const bb = await connect();
    const now = await bb.events.read({ cursor: "now" });
    assert.ok(now.items.length === 0 && now.nextCursor);
    await assert.rejects(async () => { for await (const _ of now.iterAll()) { /* never a silent end */ } },
                         (error: Error) => error instanceof PageNotFollowable && /stream/.test(error.message));
    const got: string[] = [];
    let arrived!: () => void;
    const first = new Promise<void>((done) => { arrived = done; });
    const subscription = bb.events.on("finding", (event) => { got.push(event.ref ?? ""); arrived(); }, { cursor: now.nextCursor, wait: 1 });
    await pause();
    await Promise.race([first, new Promise((_, fail) => setTimeout(() => fail(new Error("no finding event")), 10_000))]);
    subscription.cancel();
    assert.deepEqual([got, subscription.gaps.length], [["f-new"], 0]);
  },
  async impostor_after_connect() {
    const bb = (await connect()) as Client;
    assert.equal(bb.scope, "owner");
    await bb.findings.list();
    await pause();
    await assert.rejects(bb.findings.list(), EngineIdentityUnproven);
  },
  async listener_proof() {
    // The agent's listener proof (benchmark gap 15, U4), as the Python client's: homes built from the engine's own
    // record — the lookup installed (as an install does), the record naming another pid, and no lookup at all.
    await loadPlatformCode();   // proveListener is synchronous: its OS code is loaded first (as connect() does)
    const record = JSON.parse(readFileSync(join(process.env.BLACKBOX_HOME ?? "", "engine.json"), "utf8")) as { port: number; pid: number };
    const made = mkdtempSync(join(tmpdir(), "blackbox-listener-"));
    const home = (name: string, pid: number, lookup: boolean): string => {
      const folder = join(made, name);
      mkdirSync(join(folder, "agent-hooks"), { recursive: true });
      writeFileSync(join(folder, "engine.json"), JSON.stringify({ ...record, pid }));
      if (lookup) {
        copyFileSync(process.env.BLACKBOX_TEST_LOOKUP ?? "", join(folder, "agent-hooks", "dashboard_lookup.py"));
        writeFileSync(join(folder, "agent-hooks", "judge-here.json"), JSON.stringify({ interpreters: [process.env.BLACKBOX_TEST_PYTHON],
          interpreter_hashes: { [process.env.BLACKBOX_TEST_PYTHON ?? ""]: process.env.BLACKBOX_TEST_PYTHON_SHA256 } }));
      }
      return folder;
    };
    const got = {
      recorded: proveListener(record.port, home("recorded", record.pid, true)),
      another_pid: proveListener(record.port, home("another", record.pid + 1, true)),
      no_lookup: proveListener(record.port, home("bare", record.pid, false)),
    };
    assert.deepEqual(got, { recorded: "proven", another_pid: "not-ours",
                            no_lookup: process.platform === "darwin" ? "could-not-tell" : "proven" });
  },
  async port_discovery_bound_to_home() {
    const record = JSON.parse(readFileSync(join(process.env.BLACKBOX_HOME ?? "", "engine.json"), "utf8")) as { port: number };
    const env = { HERMES_HOME: "/nonexistent-hermes-home-for-the-test" };
    await assert.rejects(connect({ port: record.port, env }), EngineIdentityUnproven);
    assert.equal((await connect({ port: record.port, env, asAgent: true })).scope, "agent");
  },
  async id_encoded() {
    const bb = await connect();
    assert.equal((await bb.findings.get("a/b?c=d")).id, "a/b?c=d");
  },
  async agent_bad_names() {
    const bb = await connect({ asAgent: true });
    for (const name of ["My Bot", "custom:x", "", "a".repeat(49), "bot/../x", "-bot"]) assert.throws(() => bb.agent(name));
  },
};

const name = process.argv[2] ?? "";
if (name === "--list") { console.log(Object.keys(scenarios).sort().join("\n")); process.exit(0); }
const scenario = scenarios[name];
if (!scenario) { console.error(`no scenario ${name}`); process.exit(2); }
scenario().then(() => { console.log(`ok ${name}`); process.exit(0); },
  (error) => { console.error(`failed ${name}: ${error?.stack ?? error}`); process.exit(1); });
