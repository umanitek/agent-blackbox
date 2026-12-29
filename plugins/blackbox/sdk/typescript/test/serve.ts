/**
 * The TypeScript FakeEngine as an engine target of the conformance suite
 * (tests/plugins/test_blackbox_conformance.py): it starts a fake, sets it up for one scenario, the
 * same way the suite sets up the Python fake, and is driven over stdin/stdout:
 *
 *   tsx test/serve.ts <scenario>     prints {"home": ..., "key": ...}; then on stdin:
 *     stop    stop answering (the engine went away); prints "stopped"
 *     pause   the scenario's pause action (PAUSE; stopping by default); prints "paused"
 *     state   prints {"calls": [[operation, scope], ...], "checked": [body, ...], "clients": [header, ...]}
 *     (end)   close the fake and remove its home
 *   tsx test/serve.ts --list         every scenario it can set up, one per line
 */

import { chmodSync } from "node:fs";
import { join } from "node:path";
import readline from "node:readline";
import { FakeEngine, TROUBLES } from "../src/testing.ts";

type Setup = (fake: FakeEngine) => void | Promise<void>;
const block: Setup = (fake) => fake.scriptCheck({ decision: "block", reason: "verified threat", message: "stopped" });
const hold = (answer: "approved" | "denied"): Setup => (fake) => { fake.holdChanges = true; fake.answerHeld = answer; };
const ask = (answer: "allowed" | "denied"): Setup => (fake) => {
  fake.scriptCheck({ decision: "ask", reason: "needs the person" });
  fake.answerAsks = answer;
};
const nothing: Setup = () => {};
const emit = (...refs: string[]): Setup => (fake) => { for (const ref of refs) fake.emit("finding", ref); };

const SETUP: Record<string, Setup> = {
  owner_reads(fake) {
    block(fake);
    for (const number of [0, 1, 2]) fake.addFinding({ id: `f-${number}`, category: "dependency", severity: "high" });
  },
  held_approved: hold("approved"),
  held_denied: hold("denied"),
  agent_never_changes: nothing,
  unidentified_reads_nothing(fake) { fake.callersAreUnidentified = true; },
  unproven(fake) { fake.key = "not-the-key-in-the-file"; },
  gone: nothing,
  ...Object.fromEntries(TROUBLES.map((kind) => [`trouble_${kind.replaceAll("-", "_")}`, (fake: FakeEngine) => { fake.troubleOnCheck = kind; }])),
  agent_label: nothing,
  agent_guard_blocks: block,
  agent_guard_sends_the_command: nothing,
  agent_guard_ask_allowed: ask("allowed"),
  agent_guard_ask_denied: ask("denied"),
  agent_fail_open_and_closed: nothing,
  agent_bad_names: nothing,
  connect_while_down: (fake) => fake.stop(),
  owner_calls_without_a_usable_key(fake) { chmodSync(join(fake.home, "dashboard-change.key"), 0o644); },
  connect_while_starting(fake) { fake.failNext("health.get", 1, 503, 1, "engine_starting"); },
  check_while_starting(fake) { fake.failNext("health.get", 12, 503, 1, "engine_starting"); },   // LONG_START_READS
  reads_retried_checks_never(fake) { fake.failNext("findings.recent", 2, 503); fake.failNext("check.run", 1, 503); },
  requests_name_the_client: nothing,
  change_sent_again_applies_once: nothing,
  jobs_followed_to_their_end(fake) {
    fake.scriptJob("job_1", [{ id: "job_1", kind: "threats.sync", state: "running", progress: 0.2, message: "reading" },
                             { id: "job_1", kind: "threats.sync", state: "running", progress: 0.6, message: "compiling" },
                             { id: "job_1", kind: "threats.sync", state: "done", progress: 1.0, message: "" }]);
    fake.scriptJob("job_2", [{ id: "job_2", kind: "threats.sync", state: "running" },
                             { id: "job_2", kind: "threats.sync", state: "failed", error_code: "graph_unavailable" }]);
    fake.scriptJob("job_3", [{ id: "job_3", kind: "agents.rescan", state: "running", message: "looking" }]);
  },
  reads_wait_as_the_engine_asks(fake) { fake.failNext("findings.recent", 1, 503, 1); fake.failNext("threats.status", 1, 429, 120); },
  events_resume: emit("f-1", "f-2", "f-3"),
  events_gap_after_trim(fake) { fake.maxEvents = 3; emit("e1", "e2")(fake); },
  events_gap_after_reset: emit("e1"),
  events_now_and_on: emit("old"),
  impostor_after_connect: nothing,
  listener_proof: nothing,
  port_discovery_bound_to_home: nothing,
  owner_lists: nothing,
  id_encoded(fake) { fake.addFinding({ id: "a/b?c=d", category: "dependency", severity: "high" }); },
};

/** What a scenario's pause does (it printed "ready"); stopping the engine unless named here. */
const PAUSE: Record<string, Setup> = {
  events_resume: emit("f-4"),
  events_gap_after_trim: emit("e3", "e4", "e5", "e6"),
  events_gap_after_reset(fake) { fake.resetEvents(); fake.emit("finding", "r1"); },
  events_now_and_on(fake) { fake.emit("approval.waiting", "a1"); fake.emit("finding", "f-new"); },
  impostor_after_connect: (fake) => fake.swapInImpostor(),
};

const name = process.argv[2] ?? "";
if (name === "--list") { console.log(Object.keys(SETUP).sort().join("\n")); process.exit(0); }
const setup = SETUP[name];
if (!setup) { console.error(`no scenario ${name}`); process.exit(2); }
const fake = await FakeEngine.start();
await setup(fake);
console.log(JSON.stringify({ home: fake.home, key: fake.key }));
for await (const line of readline.createInterface({ input: process.stdin })) {
  if (line === "stop") { await fake.stop(); console.log("stopped"); }
  if (line === "pause") { await (PAUSE[name] ?? ((engine: FakeEngine) => engine.stop()))(fake); console.log("paused"); }
  if (line === "state") console.log(JSON.stringify({ calls: fake.calls, checked: fake.checked, clients: fake.clients, tokensSeen: fake.tokensSeen,
                                                    impostorTokens: fake.impostorTokens }));
}
await fake.close();
process.exit(0);
