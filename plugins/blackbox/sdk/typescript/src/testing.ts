/**
 * `FakeEngine`: a test engine for TypeScript developers' tests — no Blackbox install. The same engine as
 * the Python client's `blackbox.testing.FakeEngine`, held to the same contract by the conformance suite
 * (both clients run every scenario against both fakes).
 *
 *   import { FakeEngine } from "@umanitek/blackbox/testing";
 *   const fake = await FakeEngine.start();
 *   fake.scriptCheck({ decision: "block", reason: "verified threat" });
 *   const bb = await fake.connect();                 // owner: the fake writes its own home, record and key
 *   const agent = await fake.connect({ asAgent: true });
 *   fake.holdChanges = true;                         // holdable changes answer 428 until fake.approve(id)
 *   await fake.close();                              // stops it and removes its home
 *
 * It serves the v1 contract on a free loopback port and enforces each route's scopes from the generated
 * route table as the engine does: an agent may never change state (403 `agent_cannot_change`), an
 * unidentified caller (`callersAreUnidentified = true`) reads nothing but health, check and the threat
 * status (401). Every other public operation answers what the test scripted (`fake.answer(operation, record)`),
 * else the spec's example (`generated/examples.ts`: a shape, never data); a change is recorded in `fake.changes` and
 * held with `holdChanges`. The few it can not stand in for (`NOT_SERVED`, each with its reason, the Python fake's)
 * answer 501, never a made-up success.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { API, MIN_ENGINE_VERSION, connect, type AgentClient, type Client, type ConnectOptions } from "./client.ts";
import { KEY_FILE, RECORD_FILE } from "./discovery.ts";
import * as m from "./generated/models.ts";
import { BY_STATUS } from "./errors.ts";
import { EXAMPLES } from "./generated/examples.ts";
import { bearer, sign } from "./proof.ts";

/** The operations it has a behaviour of its own for; every other one it serves answers its scripted answer or example. */
export const OWN = ["health.get", "check.run", "events.read", "findings.recent", "findings.get", "approvals.waiting",
  "approvals.get", "settings.get", "settings.update", "threats.status", "threats.lookup", "permissions.request",
  "permissions.requests", "shields.list", "agents.list", "agents.instances", "agents.instance", "agents.coverage",
  "agents.instance_actions", "agents.profiles", "agents.process", "jobs.get"] as const;
/** The public operations it does not serve, each with why (they answer 501): the Python fake's, word for word. */
export const NOT_SERVED: Readonly<Record<string, string>> = {
  "approvals.answer":
    "only the person answers a held change, through the signed companion app on the real engine; in a test, fake.approve(id) or fake.deny(id) stands in for them",
  "approvals.challenge":
    "the person's confirmation step of a held change runs on the real engine only; in a test, fake.approve(id) or fake.deny(id) stands in for the whole answer",
  "approvals.confirm":
    "the person's confirmation step of a held change runs on the real engine only; in a test, fake.approve(id) or fake.deny(id) stands in for the whole answer",
};
/** Every public operation it serves: all but those NOT_SERVED. */
export const SERVED: readonly string[] = m.ROUTES.map((route) => route.operation).filter((op) => !(op in NOT_SERVED));
/** What `troubleOnCheck` can make a check answer (the client must block on each, security review S3). */
export const TROUBLES = ["late", "error", "not-a-verdict", "unknown-decision", "dropped", "cut", "malformed", "garbage",
  "half-formed"] as const;

/** The statuses whose answer is final for a repeated change (as the engine's router keeps them). */
const KEPT_STATUSES: ReadonlySet<number> = new Set([400, 403, 404, 409, 413]);

/** One request header as text ("" when absent or repeated). */
function header(request: http.IncomingMessage, name: string): string {
  const value = request.headers[name];
  return typeof value === "string" ? value : "";
}

/** A JSON value with every object's keys in order, so two spellings of one body compare equal. */
function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value as object).sort().map((name) => [name, sorted((value as Record<string, unknown>)[name])]));
  }
  return value;
}

class Refused extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly retryable = false,
              readonly retryAfter: number | null = null) { super(message); }
}
class Held extends Error {
  constructor(readonly approval: m.Approval) { super(approval.id); }
}

const ROUTES = m.ROUTES.map((route) => ({
  route, pattern: new RegExp("^" + route.path.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace("{id}", "([^/]+)") + "$"),
}));
const hex = (bytes: number) => crypto.randomBytes(bytes).toString("hex");
const missing = (): never => { throw new Refused(404, "not_found", "no such item"); };

/** One call as a handler sees it. */
interface Call {
  id: string;
  query: URLSearchParams;
  body: Record<string, unknown>;
  response: http.ServerResponse;
}

export class FakeEngine {
  readonly instanceId = "fake-" + hex(4);
  key = crypto.randomBytes(32).toString("base64url");
  callersAreUnidentified = false;
  holdChanges = false;
  /** Answer every held change at once ("approved" or "denied"), as if the person did. */
  answerHeld: "approved" | "denied" | null = null;
  /** Answer every ask a check raises at once ("allowed" or "denied"); null leaves it waiting. */
  answerAsks: "allowed" | "denied" | null = null;
  troubleOnCheck: (typeof TROUBLES)[number] | null = null;
  readonly calls: [string, string][] = [];
  readonly checked: Record<string, unknown>[] = [];
  /** (operation, body) of each change answered by default, in order. */
  readonly changes: [string, Record<string, unknown>][] = [];
  /** Operation -> what the test scripted it to answer (`answer`). */
  #answers = new Map<string, unknown>();
  /** Every request's `blackbox-client` header ("" none), in order. */
  readonly clients: string[] = [];
  /** The Idempotency-Keys it has seen, as the engine's router keeps them: the change, its status and its answer. */
  #keys = new Map<string, [string, number, unknown]>();
  /** The states each scripted job answers in turn (`scriptJob`). */
  #jobs = new Map<string, m.Job[]>();
  /** Every credential a request carried, in order. */
  readonly tokensSeen: string[] = [];
  /** What an impostor on the port was sent (`swapInImpostor`). */
  readonly impostorTokens: string[] = [];
  #impostor: http.Server | null = null;
  shields: m.ShieldStatus[] = [{ id: "file-shield", name: "File Shield", enabled: true, blocking: true }];
  agents: m.Agent[] = [{ id: "claude-code", name: "Claude Code", installed: true, protected: true }];
  instances: m.AgentInstance[] = [{ id: "claude-code:0000000000000001", agent: "claude-code", kind: "session", status: "live",
    started: Date.now() / 1000, last: Date.now() / 1000, project: "demo" } as m.AgentInstance];
  coverage: m.AgentCoverage[] = [{ agent: "claude-code", name: "Claude Code", state: "hooked" } as m.AgentCoverage];
  actions: Record<string, m.AgentAction[]> = { "claude-code:0000000000000001": [
    { at: Date.now() / 1000, kind: "pre_tool", tool: "bash", what: "ls", verdict: "allow" } as m.AgentAction] };
  profiles: m.AgentProfile[] = [{ agent: "claude-code", home: "~/.claude", config: "~/.claude/settings.json", hooked: true } as m.AgentProfile];
  #verdict: m.Verdict = { decision: "allow", checked: true };
  #findings: m.Finding[] = [];
  #settings: m.Settings = { mode: "block" };
  #asks: m.Ask[] = [];
  #held = new Map<string, [m.Approval, string]>();
  #resendable = new Set<string>();
  #failures = new Map<string, Array<[number, number | null, string | null]>>();
  #late = new Set<http.ServerResponse>();
  /** The event log, newest last; at most `maxEvents` kept (older ones are gone: a gap). */
  maxEvents = 1000;
  #events: [number, m.Event][] = [];
  #epoch = "e" + hex(3);
  #seq = 0;
  #waiting = new Set<() => void>();

  private constructor(readonly home: string, private readonly server: http.Server, readonly port: number,
                      readonly engineVersion: string) {}

  /** Start a fake engine with a fresh home of its own. */
  static async start(options: { engineVersion?: string } = {}): Promise<FakeEngine> {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "blackbox-fake-"));
    let fake: FakeEngine | undefined;
    const server = http.createServer((request, response) => { void fake!.reply(request, response); });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const port = (server.address() as { port: number }).port;
    fake = new FakeEngine(home, server, port, options.engineVersion ?? MIN_ENGINE_VERSION);
    // WHY this process's own pid and the time now, as a real engine records itself: an agent's listener proof
    // (`proveListener`) holds the listener to them, and the fake listens in this process.
    fs.writeFileSync(path.join(home, RECORD_FILE), JSON.stringify({ api: API, engine_version: fake.engineVersion, port,
      pid: process.pid, started_at: Math.floor(Date.now() / 1000), instance_id: fake.instanceId }), { encoding: "utf8" });
    fs.writeFileSync(path.join(home, KEY_FILE), fake.key + "\n", { encoding: "utf8", mode: 0o600 });
    return fake;
  }

  /** A client connected to this fake (owner unless `asAgent`), typed as `connect()` is. */
  connect(options: ConnectOptions & { asAgent: true }): Promise<AgentClient>;
  connect(options?: ConnectOptions & { asAgent?: false }): Promise<Client>;
  connect(options?: ConnectOptions): Promise<Client | AgentClient>;
  connect(options: ConnectOptions = {}): Promise<Client | AgentClient> { return connect({ ...options, home: this.home }); }

  scriptCheck(verdict: m.Verdict): void { this.#verdict = verdict; }
  addFinding(finding: m.Finding): void { this.#findings.push(finding); this.emit("finding", finding.id, finding.title ?? ""); }

  /** Append one event to the log (the oldest beyond `maxEvents` are dropped) and wake long-polls; `outcome`: how a
   * closing one (`ask.answered`, `approval.done`) closed. */
  emit(kind: string, ref = "", summary = "", outcome = ""): m.Event {
    this.#seq += 1;
    const event = { cursor: `${this.#epoch}.${this.#seq}`, kind, at: Date.now() / 1000, ref, summary, outcome } as m.Event;
    this.#events = [...this.#events, [this.#seq, event] as [number, m.Event]].slice(-this.maxEvents);
    this.wake();
    return event;
  }

  /** The log is lost (as after a reinstall): a new epoch, nothing kept. Cursors from before get a gap. */
  resetEvents(): void { this.#epoch = "e" + hex(3); this.#seq = 0; this.#events = []; }

  private wake(): void { for (const done of this.#waiting) done(); this.#waiting.clear(); }
  /** `jobs.get` of `id` answers `states` one per read, then the last one again: for testing a wait. */
  scriptJob(id: string, states: m.Job[]): void { this.#jobs.set(id, [...states]); }
  /** The next `times` calls of `operation` answer `status` (a 5xx or a 429 is marked retryable), with a `Retry-After`
   * of `retryAfter` seconds when given. `code` is the error code the answer carries (default: the status's); for
   * example `failNext("health.get", 1, 503, null, "engine_starting")` answers as an engine still starting does. */
  failNext(operation: string, times = 1, status = 503, retryAfter: number | null = null, code: string | null = null): void {
    this.#failures.set(operation, [...(this.#failures.get(operation) ?? []), ...Array(times).fill([status, retryAfter, code])]);
  }
  /** What `operation` answers from now on (a record; for a list operation, an array of them), in place of its example.
   * Only for an operation without a behaviour of its own (`OWN` has its own scripts). */
  answer(operation: string, record: unknown): void {
    if ((OWN as readonly string[]).includes(operation) || !SERVED.includes(operation)) {
      throw new Error(`${operation} is scripted another way (OWN) or not served (NOT_SERVED)`);
    }
    this.#answers.set(operation, record);
  }
  /** `operation`'s example answer (the spec's), what it answers until the test scripts another. */
  example(operation: string): unknown { return structuredClone(EXAMPLES[operation]); }
  /** The person said yes: the same change, sent again, applies (as the engine's approvals do). */
  approve(id: string): void { this.close_(id, "approved"); }
  deny(id: string): void { this.close_(id, "denied"); }

  /** Stop answering, as an engine that went away (its port closes); the home stays until `close()`. */
  async stop(): Promise<void> {
    this.wake();
    for (const response of this.#late) response.destroy();
    this.server.closeAllConnections();
    await new Promise<void>((done) => this.server.close(() => done()));
  }

  /** Stop, and let another program take the port: it answers like an engine (a proof it can not sign, empty
   * lists) and keeps every credential it is sent. Tests that a client never sends its credential to a listener
   * that did not prove itself on that connection (J13). */
  async swapInImpostor(): Promise<void> {
    await this.stop();
    const impostor = http.createServer((request, response) => {
      const token = request.headers["x-blackbox-token"];
      if (typeof token === "string" && token) this.impostorTokens.push(token);
      const data = JSON.stringify({ state: "on", api: API, engine_version: this.engineVersion, home: this.home,
                                    instance_id: this.instanceId, proof: "0".repeat(64), items: [], next_cursor: null });
      response.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(data) });
      response.end(data);
    });
    await new Promise<void>((done) => impostor.listen(this.port, "127.0.0.1", done));
    this.#impostor = impostor;
  }

  async close(): Promise<void> {
    if (this.#impostor) { this.#impostor.closeAllConnections(); await new Promise((done) => this.#impostor!.close(done)); }
    if (this.server.listening) await this.stop();
    fs.rmSync(this.home, { recursive: true, force: true });
  }

  private close_(id: string, state: "approved" | "denied"): void {
    const held = this.#held.get(id);
    if (!held) return;
    this.#held.set(id, [{ ...held[0], state }, held[1]]);
    if (state === "approved") this.#resendable.add(held[1]);
    this.emit("approval.done", id, state, state);
  }

  private scope(token: string): string {
    if (token) this.tokensSeen.push(token);
    const given = Buffer.from(token), expected = Buffer.from(bearer(this.key));
    if (token && given.length === expected.length && crypto.timingSafeEqual(given, expected)) return "owner";
    return this.callersAreUnidentified ? "unidentified" : "agent";
  }

  private admit(route: m.Route, scope: string): void {
    if (route.scopes.includes(scope)) return;
    if (scope === "unidentified") throw new Refused(401, "not_authorized", "this route needs a credential");
    if (scope === "agent" && route.changes) throw new Refused(403, "agent_cannot_change", "an agent can not change this");
    throw new Refused(403, "scope_refused", "this caller's scope can not use this route");
  }

  private holdUnlessApproved(summary: string, operation: string, body: unknown): void {
    const key = operation + JSON.stringify(body);
    if (this.#resendable.delete(key)) return;
    const approval: m.Approval = { id: "a-" + hex(4), summary, state: "waiting", expires_at: Date.now() / 1000 + 120 };
    this.#held.set(approval.id, [approval, key]);
    this.emit("approval.waiting", approval.id, summary);
    if (this.answerHeld) this.close_(approval.id, this.answerHeld);
    throw new Held(approval);
  }

  private page<T>(items: readonly T[]) { return { items, next_cursor: null }; }

  private async check(body: Record<string, unknown>, response: http.ServerResponse): Promise<unknown> {
    this.checked.push(body);
    if (this.troubleOnCheck === "late") {
      this.#late.add(response);
      await new Promise((done) => response.on("close", done));
      return undefined;
    }
    if (this.troubleOnCheck === "error") throw new Refused(500, "internal", "the fake engine failed on purpose");
    if (this.troubleOnCheck === "dropped") { response.socket?.destroy(); return undefined; }   // no answer at all
    if (this.troubleOnCheck === "garbage") {   // not HTTP at all
      response.socket?.end("NOT HTTP AT ALL\r\n\r\n");
      return undefined;
    }
    if (this.troubleOnCheck === "malformed") return { decision: ["allow"], checked: true, findings: "none" };   // almost a verdict
    if (this.troubleOnCheck === "cut") {   // a 200 and part of the body, then the line ends
      response.writeHead(200, { "content-type": "application/json", "content-length": 400 });
      response.write('{"decision": "allow", "checked": tr');
      setImmediate(() => response.socket?.destroy());
      return undefined;
    }
    if (this.troubleOnCheck === "not-a-verdict") return { hello: "this is not a verdict" };
    if (this.troubleOnCheck === "unknown-decision") return { ...this.#verdict, decision: "maybe" };
    if (this.troubleOnCheck === "half-formed") {   // an allow whose finding has no id, category or severity
      return { ...this.#verdict, decision: "allow", findings: [{ title: "a finding without an id" }] };
    }
    if (this.#verdict.decision === "ask") {
      const ask = this.newAsk(String(body.agent ?? "fake-agent"), String(body.tool ?? ""), "", this.answerAsks ?? "waiting");
      return { ...this.#verdict, ask_id: ask.id };
    }
    return this.#verdict;
  }

  /** What each served operation answers (a table, so adding one is one line). */
  private readonly handlers: Record<string, (call: Call) => unknown> = {
    "health.get": ({ query }) => this.health(query.get("nonce") ?? ""),
    "check.run": ({ body, response }) => this.check(body, response),
    "events.read": ({ query }) => this.eventsAfter(query.get("cursor") ?? "", query.get("kinds") ?? "", Number(query.get("wait") ?? 0)),
    "findings.recent": ({ query }) => this.findingsPage(Number(query.get("limit") ?? 20), Number(query.get("cursor") ?? 0)),
    "findings.get": ({ id }) => this.#findings.find((item) => item.id === id) ?? missing(),
    "approvals.waiting": () => this.page([...this.#held.values()].map(([a]) => a).filter((a) => a.state === "waiting")),
    "approvals.get": ({ id }) => this.#held.get(id)?.[0] ?? missing(),
    "settings.get": () => this.#settings,
    "settings.update": ({ body }) => this.updateSettings(body),
    "threats.status": () => ({ state: "synced" }),
    "threats.lookup": ({ query }) => ({ value: query.get("value") ?? "", found: false }),
    "permissions.request": ({ body }) => this.newAsk("fake-agent", String(body.capability ?? ""), String(body.what ?? "")),
    "permissions.requests": () => this.page(this.#asks),
    "shields.list": () => this.page(this.shields),
    "agents.list": () => this.page(this.agents),
    "agents.instances": ({ query }) => this.page(this.instances.filter((item) => (item.status === "ended") === (query.get("state") === "ended"))),
    "agents.instance": ({ id }) => this.instances.find((item) => item.id === id) ?? missing(),
    "agents.coverage": () => this.page(this.coverage),
    "agents.instance_actions": ({ id }) => (this.actions[id] ? this.page(this.actions[id]) : missing()),
    "agents.profiles": () => this.page(this.profiles),
    "agents.process": ({ id }) => ({ pid: /^\d+$/.test(id) ? Number(id) : 0 }) as m.AgentProcess,
    "jobs.get": ({ id }) => {
      const states = this.#jobs.get(id);
      return !states?.length ? missing() : states.length > 1 ? states.shift() : states[0];
    },
  };

  /** The events after `cursor`: a gap first when its epoch is gone or its place was trimmed; waits up to
   * `wait` seconds (at most 25) for the next when there is none. */
  private async eventsAfter(cursor: string, kinds: string, wait: number) {
    const wanted = new Set(kinds.split(",").filter(Boolean));
    let page = this.pageAfter(cursor, wanted);
    if (!page.items.length && cursor !== "now" && wait > 0 && this.server.listening) {
      await new Promise<void>((done) => {
        const timer = setTimeout(() => { this.#waiting.delete(wake); done(); }, Math.min(wait, 25) * 1000);
        const wake = () => { clearTimeout(timer); done(); };
        this.#waiting.add(wake);
      });
      page = this.pageAfter(cursor, wanted);
    }
    return page;
  }

  private pageAfter(cursor: string, wanted: Set<string>) {
    const head = `${this.#epoch}.${this.#seq}`;
    if (cursor === "now") return { items: [] as m.Event[], next_cursor: head };
    const [epoch, seqText = ""] = cursor.split(".");
    let start = /^\d+$/.test(seqText) ? Number(seqText) : 0;
    let gap: [string, string] | null = null;
    const oldest = this.#events[0]?.[0] ?? this.#seq + 1;
    if (cursor && epoch !== this.#epoch) { start = 0; gap = [cursor, `${this.#epoch}.0`]; }
    else if (start < oldest - 1) { start = oldest - 1; gap = [cursor || `${this.#epoch}.0`, `${this.#epoch}.${oldest - 1}`]; }
    const items = this.#events.filter(([seq, event]) => seq > start && (!wanted.size || wanted.has(event.kind))).map(([, event]) => event);
    if (gap) items.unshift({ cursor: gap[1], kind: "gap", at: Date.now() / 1000, gap_from: gap[0], gap_to: gap[1],
                             summary: "events behind this cursor can no longer be read" } as m.Event);
    return { items, next_cursor: head };
  }

  private health(nonce: string): m.Health {
    return { state: "on", api: API, engine_version: this.engineVersion, home: this.home, instance_id: this.instanceId,
             proof: nonce ? sign(this.key, nonce, this.port, this.instanceId) : null };
  }

  /** An operation without a behaviour of its own: held when asked, recorded, answered (scripted, else its example). */
  private byDefault(route: m.Route, body: Record<string, unknown>): unknown {
    if (route.changes && this.holdChanges && route.mayHold) {
      this.holdUnlessApproved(`${route.operation} (a change the fake engine holds)`, route.operation, body);
    }
    if (route.changes) this.changes.push([route.operation, body]);
    if (!this.#answers.has(route.operation)) return this.example(route.operation);
    const scripted = this.#answers.get(route.operation);
    return Array.isArray(scripted) ? this.page(scripted) : scripted;
  }

  private findingsPage(limit: number, offset: number) {
    const more = this.#findings.length > offset + limit;
    return { items: this.#findings.slice(offset, offset + limit), next_cursor: more ? String(offset + limit) : null,
             total: this.#findings.length };   // as the engine answers the owner (an exact count)
  }

  private updateSettings(body: Record<string, unknown>): m.Settings {
    if (this.holdChanges) this.holdUnlessApproved("change protection settings", "settings.update", body);
    const change = Object.fromEntries((["mode", "block_severity"] as const)
      .filter((name) => body[name] !== undefined && body[name] !== null).map((name) => [name, body[name]]));
    this.#settings = { ...this.#settings, ...change } as m.Settings;
    return this.#settings;
  }

  private newAsk(agent: string, capability: string, what = "", state: m.Ask["state"] = "waiting"): m.Ask {
    const ask: m.Ask = { id: "ask-" + hex(4), agent, capability, what, state, asked_at: Date.now() / 1000 };
    this.#asks.push(ask);
    return ask;
  }

  private async dispatch(method: string, raw: string, token: string, body: Record<string, unknown>,
                       response: http.ServerResponse): Promise<[number, unknown]> {
    const url = new URL(raw, "http://127.0.0.1");
    for (const { route, pattern } of ROUTES) {
      const found = pattern.exec(url.pathname);
      if (!found || route.method !== method) continue;
      const scope = this.scope(token);
      this.calls.push([route.operation, scope]);
      this.admit(route, scope);
      const [status, retryAfter, code] = this.#failures.get(route.operation)?.shift() ?? [0, null, null];
      if (status) throw new Refused(status, code ?? BY_STATUS[status] ?? (status >= 500 ? "internal" : "invalid_request"), `the fake engine answered ${status} on purpose`, status >= 500 || status === 429, retryAfter);
      const handler = this.handlers[route.operation];
      if (!handler && !SERVED.includes(route.operation)) {
        throw new Refused(501, "internal", `the fake engine does not serve ${route.operation}: ${NOT_SERVED[route.operation] ?? ""}`);
      }
      if (!handler) return [200, this.byDefault(route, body)];
      return [200, await handler({ id: decodeURIComponent(found[1] ?? ""), query: url.searchParams, body, response })];
    }
    throw new Refused(404, "not_found", `no v1 route ${method} ${url.pathname}`);
  }

  private async reply(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    const requestId = "fake-" + hex(4);
    this.clients.push(header(request, "blackbox-client"));
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    let status: number, answer: unknown;
    const extra: Record<string, string> = {};
    const key = request.method === "POST" ? header(request, "idempotency-key") : "";
    let change = "", replayed = false;
    try {
      const text = Buffer.concat(chunks).toString("utf8");
      const body: Record<string, unknown> = text ? JSON.parse(text) : {};
      change = (request.url ?? "/") + JSON.stringify(sorted(body));
      const kept = this.replayFor(key, change);
      if (kept) { [status, answer] = kept; replayed = true; extra["idempotent-replayed"] = "true"; }
      else {
        [status, answer] = await this.dispatch(request.method ?? "GET", request.url ?? "/", header(request, "x-blackbox-token"),
                                             body, response);
        if (answer === undefined) return;   // a late answer the test ended
      }
    } catch (error) {
      [status, answer] = this.failure(error, requestId, extra);
    }
    if (!replayed) this.keep(key, change, status, answer);
    const data = Buffer.from(JSON.stringify(answer), "utf8");
    response.writeHead(status, { "content-type": "application/json", "content-length": data.length, "x-request-id": requestId, ...extra });
    response.end(data);
  }

  /** A failed request's status and answer: a held change (428) or the error envelope (a Retry-After into `extra`). */
  private failure(error: unknown, requestId: string, extra: Record<string, string>): [number, unknown] {
    if (error instanceof Held) return [428, { approval: error.approval }];
    const refused = error instanceof Refused ? error : new Refused(500, "internal", String(error));
    if (refused.retryAfter !== null) extra["retry-after"] = String(refused.retryAfter);
    return [refused.status, { error: { code: refused.code, message: refused.message, request_id: requestId,
      doc_url: `http://127.0.0.1:${this.port}/docs/errors/${refused.code}`, retryable: refused.retryable, details: {} } }];
  }

  /** The first answer kept for this key, when it named this same change; another change under it is refused. */
  private replayFor(key: string, change: string): [number, unknown] | undefined {
    const kept = key ? this.#keys.get(key) : undefined;
    if (kept && kept[0] !== change) throw new Refused(409, "idempotency_key_reused", "this Idempotency-Key was sent with another change");
    return kept ? [kept[1], kept[2]] : undefined;
  }

  /** As the engine's router: a final answer is kept for its key; a held (428), rate-limited or failed one is not. */
  private keep(key: string, change: string, status: number, answer: unknown): void {
    if (!key || this.#keys.has(key) || !((status >= 200 && status < 300) || KEPT_STATUSES.has(status))) return;
    this.#keys.set(key, [change, status, answer]);
  }
}
