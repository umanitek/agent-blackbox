/**
 * `connect()` and the clients: the one connection rule, the same as the
 * Python client's.
 *
 *   import * as blackbox from "@umanitek/blackbox";
 *   const bb = await blackbox.connect();                       // the person's own program: a Client when it holds the key
 *   const agent = await blackbox.connect({ asAgent: true });   // code an agent runs: never reads the key, an AgentClient
 *   const verdict = await agent.check("exec", { command: "npm install left-pad" });
 *   bb.running                                         // false while no engine answers (connect() never throws for that)
 *   await blackbox.connect({ timeoutMs: 2000, readRetries: 1, onUnavailable: "block" });   // typed options
 *
 * In order: the home (`home`, else `BLACKBOX_HOME`, else ask the port and check that home's record names
 * it); the record; for an owner, a fresh nonce the engine must sign for the recorded port and instance
 * before the key is sent; the version. A 401 re-reads the key once. The key is never shown.
 */

import { BlackboxError, EngineConnectionLost, EngineIdentityUnproven, EngineNotRunning, EngineStarting, EngineTimeout, EngineTooOld, NOT_CONNECTED_WHY, NotAuthorized, OtherProgram, RateLimited } from "./errors.ts";
import { Agent, type AgentOptions } from "./agent.ts";
import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import * as discovery from "./discovery.ts";
import { loadPlatformCode } from "./listener.ts";
import { Events } from "./events.ts";
import { decodeHealth, decodeVerdict } from "./generated/decode.ts";
import type * as m from "./generated/models.ts";
import * as agentNs from "./agent_namespaces.ts";
import * as ns from "./namespaces.ts";
import * as shieldNs from "./shield_namespaces.ts";
import { Transport, type Answer, type OwnerProof } from "./transport.ts";

export const API = "v1";
/** The oldest engine this client works with: the engine its own install runs (the release raises both). */
export const MIN_ENGINE_VERSION = "1.10.0";
// From the generated route table, like every other path (S1).
const HEALTH_PATH = ns.op("health.get").path;
const CHECK_PATH = ns.op("check.run").path;
const DECISIONS: ReadonlySet<string> = new Set(["allow", "flag", "ask", "block"]);
/** The key every change sent inside `withIdempotencyKey` carries (none outside: each change gets a key of its own). */
const changeKey = new AsyncLocalStorage<string>();

/** A fresh key for one change (a random UUID's 32 hex digits). */
export function newIdempotencyKey(): string { return randomUUID().replaceAll("-", ""); }

/** The longest computed pause between two read attempts; the engine's own Retry-After is not capped. */
export const MAX_BACKOFF_MS = 4000;

/** How long to wait before retry `attempt` + 1: the engine's `Retry-After` exactly, else "full jitter" — a random wait
 * up to the doubled backoff, capped — so many clients turned away at once do not come back at once. */
function pauseBeforeRetry(error: unknown, attempt: number, backoffMs: number): number {
  if (error instanceof BlackboxError && error.retryAfter !== null) return error.retryAfter * 1000;
  return Math.random() * Math.min(MAX_BACKOFF_MS, backoffMs * 2 ** attempt);
}

/** How a client talks to the engine (the Python client's `ClientOptions`). */
export interface ClientOptions {
  /** Milliseconds per request (default 5000). */
  timeoutMs?: number;
  /** How many times a read is asked again after a retryable failure; never a change, never a check (default 2). */
  readRetries?: number;
  /** The first pause before a retry, doubled each time, capped at `MAX_BACKOFF_MS` and jittered (a random wait up to
   * it; default 250 ms). */
  retryBackoffMs?: number;
  /** The most milliseconds one read waits in all; an engine asking for a longer wait (its `Retry-After`) is answered
   * with the error at once, its `retryAfter` set (default 10000). */
  retryBudgetMs?: number;
  /** What `check()` does when no engine is there: "allow" (fail-open, the default) or "block". */
  onUnavailable?: "allow" | "block";
}

export interface ConnectOptions extends ClientOptions {
  home?: string;
  port?: number;
  asAgent?: boolean;
  env?: NodeJS.ProcessEnv;
}

export interface CheckOptions {
  cwd?: string;
  timeoutMs?: number;
  /** What to do when the engine is not there at all (default: the client's `onUnavailable`). */
  onUnavailable?: "allow" | "block";
  /** The label of a developer's own agent (`custom:<name>`; set by `bb.agent`). */
  agent?: string;
}

function version(text: string): number[] {
  return text.split("+")[0]!.split("-")[0]!.split(".").map((piece) => (/^\d+$/.test(piece) ? Number(piece) : 0));
}

function older(a: number[], b: number[]): boolean {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0);
  }
  return false;
}

/** The health answer, or EngineTooOld when the program on the port serves no /api/v1. WHY a bare 403 is
 * too old: a released 1.9 engine's gate refuses every /api/v1 path with an un-enveloped 403 before any router, and a
 * current engine's own refusal is always enveloped. WHY no baseUrl: the program that answered may not yet be proven
 * Blackbox, and an error's help link never points at it (the identity errors' rule).
 *
 * OtherProgram when the answer is no engine's at all (a web page, a bare 404, a redirect, another service's
 * JSON): the engine is not there, so the caller's fail-safe applies. WHY asked again without the key when the proof
 * failed: only the bare answer tells an ordinary site from a program posing as Blackbox. */
async function readHealth(transport: Transport, owner: OwnerProof | null): Promise<m.Health> {
  const other = () => new OtherProgram(`another program, not Blackbox, answers on port ${transport.port}`);
  let body: unknown;
  try {
    body = (await transport.send("GET", HEALTH_PATH, { owner })).body;
  } catch (error) {
    if (error instanceof EngineIdentityUnproven && owner) {
      const bare: unknown = await readHealth(transport, null).catch((again: unknown) => again);
      throw bare instanceof OtherProgram ? bare : error;   // an engine's answer, or none: the failed proof is what to say
    }
    if (!(error instanceof BlackboxError) || error.enveloped || error instanceof EngineIdentityUnproven
        || NOT_CONNECTED_WHY.some(([kind]) => error instanceof kind)) throw error;
    // WHY not "another program" for a 5xx: a broken engine may answer this too, and a check then blocks
    if (error.status >= 500) throw new EngineConnectionLost(`the program on port ${transport.port} answered ${error.status} and nothing an engine says`);
    if (error.status !== 403) throw other();
    throw new EngineTooOld(`this SDK needs Blackbox ${MIN_ENGINE_VERSION} or newer (API ${API}); this Blackbox serves no /api/${API}: it is older`);
  }
  try { return decodeHealth(body); } catch { throw other(); }
}

/** What a refused agent name means and what to do. WHY the client's own words and not the engine's message: an
 * agent client holds no key, so the program that answered is not proven to be Blackbox. */
function nameRefused(name: string): string {
  return `. The agent name ${name} is not registered for this program. Register it first: run this program once with the `
    + "owner's client, connect() without asAgent: true, and make one check under the name. If another program already has "
    + `the name, free it with \`blackbox forget-agent ${name.split(":")[1] ?? ""}\``;
}

function unchecked(decision: "allow" | "block", reason: string, why = ""): m.Verdict {
  return { decision, checked: false, reason, findings: [], overridden: false, ask_id: null, doc_url: "",
           message: "Blackbox could not judge this call" + (decision === "block" ? ": refused" : "") + why };
}

type Settled = Required<ClientOptions>;

function settle(options: ClientOptions): Settled {
  const settled: Settled = { timeoutMs: options.timeoutMs ?? 5000, readRetries: options.readRetries ?? 2,
                             retryBackoffMs: options.retryBackoffMs ?? 250, retryBudgetMs: options.retryBudgetMs ?? 10_000,
                             onUnavailable: options.onUnavailable ?? "allow" };
  if (settled.onUnavailable !== "allow" && settled.onUnavailable !== "block") throw new Error("onUnavailable is 'allow' or 'block'");
  if (!(settled.timeoutMs > 0) || settled.readRetries < 0 || settled.retryBackoffMs < 0 || settled.retryBudgetMs < 0) {
    throw new Error("timeoutMs must be positive; readRetries, retryBackoffMs and retryBudgetMs not negative");
  }
  return settled;
}

function realPath(target: string): string {
  try { return fs.realpathSync(target); } catch { return path.resolve(target); }
}

/** Whether a read may be asked again: the engine said so (`retryable` on any answer: its own 503 is
 * `engine_unavailable`), or the engine was not reached, late or cut off, or asked us to slow down. */
function retryable(error: unknown): boolean {
  return (error instanceof BlackboxError && error.retryable)
    || error instanceof EngineNotRunning || error instanceof EngineTimeout || error instanceof EngineConnectionLost
    || error instanceof RateLimited;
}

/** The connection state one client keeps: where the engine is and, once it proved itself, how to reach it. */
class Link {
  record: discovery.EngineRecord | null = null;
  transport: Transport | null = null;
  token = "";

  ownerUnavailable = "";
  /** Not connected, but a key this program may use waits in the home: a hint for `scope` until the next call is
   * refused or connects (the key is proven only then). */
  ownerExpected = false;
  /** Why `connect()` or the last call left it unconnected (`NOT_CONNECTED_WHY`); "" once connected. */
  whyNotRunning = "not running";

  constructor(public home: string | null, readonly port: number, readonly asAgent: boolean, readonly options: Settled,
              readonly env: NodeJS.ProcessEnv) {}

  async establish(): Promise<void> {
    let home = this.home;
    let expected: number | undefined;
    if (!home) {
      const named = (await readHealth(new Transport("127.0.0.1", this.port, this.options.timeoutMs), null)).home;
      if (!named) throw new EngineIdentityUnproven(`the program on port ${this.port} does not name an engine home`);
      home = named; expected = this.port;
      // J14: an owner believes only the expected home; any program can set up a home and a key of its own.
      const believed = new Set(discovery.expectedHomes(this.env).map(realPath));
      if (!this.asAgent && !believed.has(realPath(home))) {
        throw new EngineIdentityUnproven(`the engine on port ${this.port} names ${home}, not the expected ${[...believed][0]}; pass home to use another engine home`);
      }
    }
    const record = discovery.readRecord(home);
    if (expected !== undefined && record.port !== expected) {
      throw new EngineIdentityUnproven(`the engine on port ${expected} names ${home}, whose record is for port ${record.port}`);
    }
    const transport = new Transport("127.0.0.1", record.port, this.options.timeoutMs);
    const key = this.asAgent ? "" : discovery.readOwnerKey(home);
    if (!this.asAgent && !discovery.KEY_PERMISSIONS_CHECKABLE && fs.existsSync(path.join(home, discovery.KEY_FILE))) {
      this.ownerUnavailable = discovery.NOT_SUPPORTED;
      console.warn(`blackbox: ${discovery.NOT_SUPPORTED}`);
    }
    const owner = key ? { key, port: record.port, instanceId: record.instanceId } : null;
    const health = await readHealth(transport, owner);   // proven first when owner
    if (health.api !== API || older(version(String(health.engine_version ?? "")), version(MIN_ENGINE_VERSION))) {
      throw new EngineTooOld(`this SDK needs Blackbox ${MIN_ENGINE_VERSION} or newer (API ${API}); you have ${health.engine_version || "an unknown version"}`, { baseUrl: transport.baseUrl });
    }
    this.home = home; this.record = record; this.transport = transport; this.token = key; this.whyNotRunning = "";
  }

  /** `establish()`, recording why when it can not (`whyNotRunning`, `NOT_CONNECTED_WHY`), at `connect()` and on every
   * later call alike, so the reason is never an old one. */
  async reconnect(): Promise<void> {
    try { await this.establish(); }
    catch (error) {
      const why = NOT_CONNECTED_WHY.find(([kind]) => error instanceof kind);
      if (why) this.whyNotRunning = why[1];
      throw error;
    }
  }

  drop(): void {
    // WHY remember the key first: an owner whose connection dropped is still the owner (its next call connects with
    // the same key), so `scope` must not read "agent" while the engine restarts.
    this.ownerExpected = this.ownerExpected || Boolean(this.token);
    if (this.transport !== null) this.whyNotRunning = "connection lost";
    this.record = null; this.transport = null; this.token = "";
  }

  /** What proves each owner connection (null for an agent client). */
  owner(): OwnerProof | null {
    return this.token && this.record ? { key: this.token, port: this.record.port, instanceId: this.record.instanceId } : null;
  }
}

/** A client with no secret: what code an agent runs may use. Only the self-scoped namespaces. */
export class AgentClient implements ns.Requester {
  readonly findings: ns.AgentFindings;
  readonly events: Events;
  readonly permissions: ns.AgentPermissions;
  readonly threats: ns.Threats;
  /** Its own sessions (an agent's client: `agents.sessions`); the person's client narrows it to every agent and every
   * session (`Agents`). */
  readonly agents: agentNs.OwnAgents;
  readonly #link: Link;

  /** @internal Build it with `connect()`. */
  constructor(link: unknown) {
    this.#link = link as Link;
    this.findings = this.makeFindings();
    this.events = new Events(this);
    this.agents = this.makeAgents();
    this.permissions = this.makePermissions();
    this.threats = this.makeThreats();
  }

  protected makeFindings(): ns.AgentFindings { return new ns.AgentFindings(this); }
  protected makeAgents(): agentNs.OwnAgents { return new agentNs.OwnAgents(this); }
  protected makePermissions(): ns.AgentPermissions { return new ns.AgentPermissions(this); }
  protected makeThreats(): ns.Threats { return new ns.Threats(this); }

  get home(): string | null { return this.#link.home; }
  /** Why this client is not an owner although it was not asked to be an agent ("" when nothing stops it). */
  get ownerUnavailable(): string { return this.#link.ownerUnavailable; }
  get options(): Readonly<Required<ClientOptions>> { return this.#link.options; }
  /** True once the engine answered and proved itself (and until a call finds it gone). */
  get running(): boolean { return this.#link.transport !== null; }
  /** "" while connected, else why not (`NOT_CONNECTED_WHY`): read it instead of asking the engine again. */
  get whyNotRunning(): string { return this.running ? "" : this.#link.whyNotRunning; }
  /** The proven engine's address ("" before it answered): the help link of an error raised on its verdict. */
  get engineUrl(): string { return this.#link.transport?.baseUrl ?? ""; }
  /** "owner" while this client holds the owner key (or, not connected yet, one waits for it), else "agent". */
  get scope(): "owner" | "agent" {
    return this.#link.token || (!this.#link.transport && this.#link.ownerExpected) ? "owner" : "agent";
  }
  toString(): string {
    const state = this.#link.record ? `port=${this.#link.record.port}` : "not running";
    return `<blackbox ${this.constructor.name} ${this.scope} ${state} home=${this.home}>`;
  }
  toJSON(): string { return this.toString(); }

  /** The engine's coarse health; `state: "off"` when no engine answers (nothing listens, not in time, or the
   * connection ended without an answer) and `"starting"` inside its start window (never throws for either). */
  async health(): Promise<m.Health> {
    try { return decodeHealth((await this.sendOnce("GET", HEALTH_PATH, {})).body); }
    catch (error) {
      if (!NOT_CONNECTED_WHY.some(([kind]) => error instanceof kind)) throw error;
      return { state: error instanceof EngineStarting ? "starting" : "off", api: API, home: this.home ?? "" } as m.Health;
    }
  }

  /** Protect your own agent or bot: `agent.check` and `agent.guard` (see `Agent`). */
  agent(name: string, options: AgentOptions = {}): Agent {
    return new Agent(this, name, { ...options, onUnavailable: options.onUnavailable ?? this.options.onUnavailable });
  }

  /** Connect before a check when not connected; the unchecked verdict when that fails, else null. WHY connect first:
   * nothing listening or still starting is "not there" (`onUnavailable`); reached and quiet is a block. */
  private async connectForCheck(onUnavailable: "allow" | "block"): Promise<m.Verdict | null> {
    if (this.running) return null;
    try { await this.#link.reconnect(); return null; }
    catch (error) {
      if (error instanceof EngineNotRunning || error instanceof EngineStarting) return unchecked(onUnavailable, error.code);
      return unchecked("block", error instanceof BlackboxError ? error.code : "internal");   // timed out, cut, unproven
    }
  }

  /**
   * Blackbox's verdict on one action before it runs. Never throws for the engine's sake, never retried.
   *
   * COOPERATIVE, NOT A BOUNDARY (security review S3): it protects a program that calls it and obeys it; a program
   * that skips it is protected only by Blackbox's hooks and sandbox. Without a verdict, `checked` is false
   * and `reason` says why: nothing listening, an ordinary site instead of an engine, or an engine still starting, gives `onUnavailable` (the client's,
   * "allow" by default); an engine that was reached and gave anything but a verdict, connecting or checking (late,
   * an error, a half-formed answer, a connection cut without one) is a block.
   *
   * `checked` true means Blackbox judged the call, not that the threat graph was asked: do not read it as clean
   * (`Verdict` says what can pass while the graph does not answer, and how to tell).
   */
  async check(tool: string, args: Record<string, unknown> = {}, options: CheckOptions = {}): Promise<m.Verdict> {
    const onUnavailable = options.onUnavailable ?? this.options.onUnavailable;
    const notConnected = await this.connectForCheck(onUnavailable);
    if (notConnected) return notConnected;
    let answer: Answer;
    try {
      const body: Record<string, unknown> = { tool, args, cwd: options.cwd ?? "" };
      if (options.agent) body.agent = options.agent;
      answer = await this.request("POST", CHECK_PATH, { body, timeoutMs: options.timeoutMs });
    } catch (error) {
      // gone, or answered "not ready yet": not there; anything else after the check was sent is a block
      if (error instanceof EngineNotRunning || error instanceof EngineStarting) return unchecked(onUnavailable, error.code);
      const code = error instanceof BlackboxError ? error.code : "internal";
      return unchecked("block", code, code === "agent_not_trusted" ? nameRefused(options.agent ?? "") : "");
    }
    const verdict = answer.body as Partial<m.Verdict> | null;
    if (answer.status !== 200 || !verdict || typeof verdict !== "object" || typeof verdict.decision !== "string"
        || !DECISIONS.has(verdict.decision) || !Array.isArray(verdict.findings ?? [])) {
      return unchecked("block", "not_a_verdict");
    }
    // WHY inside a try: the generated decoder fills every default (S2) and throws on a finding without its id, category or
    // severity; a half-formed verdict is a block, and check() never throws because of the engine.
    try {
      return decodeVerdict(verdict);
    } catch {
      return unchecked("block", "not_a_verdict");
    }
  }

  /** One v1 request with this client's credential, connecting first when needed. A 428 is returned, every
   * other failure thrown. Reads are retried (`options.readRetries`); changes never. */
  /** Every change sent inside `run` carries `key` (a new one when none): sent again inside, the SAME change is applied
   * once and answers its first outcome (`Change.replayed`). Use it to retry a change whose answer was lost:
   *
   *   await bb.withIdempotencyKey(async () => {
   *     try { await bb.settings.set({ mode: "block" }); }
   *     catch (error) { if (error instanceof EngineConnectionLost) await bb.settings.set({ mode: "block" }); else throw error; }
   *   });
   *
   * Changes are still never retried for you. A key names one change: another change under it is refused
   * (`IdempotencyKeyReused`). The engine keeps a key's answer 10 minutes, in memory. */
  withIdempotencyKey<R>(run: (key: string) => Promise<R>, key?: string): Promise<R> {
    const chosen = key ?? newIdempotencyKey();
    return changeKey.run(chosen, () => run(chosen));
  }

  async request(method: string, path: string, options: { query?: Record<string, string>; body?: unknown; timeoutMs?: number } = {}): Promise<Answer> {
    if (method === "POST" && path !== CHECK_PATH) {   // a change: never retried, always keyed
      const key = changeKey.getStore() ?? newIdempotencyKey();
      try { return await this.sendOnce(method, path, { ...options, headers: { "idempotency-key": key } }); }
      catch (error) { if (error instanceof BlackboxError) error.idempotencyKey = key; throw error; }
    }
    const attempts = 1 + (method === "GET" ? this.options.readRetries : 0);
    let waited = 0;
    for (let attempt = 0; ; attempt++) {
      let wait: number;
      try { return await this.sendOnce(method, path, options); }
      catch (error) {
        if (attempt + 1 >= attempts || !retryable(error)) throw error;
        wait = pauseBeforeRetry(error, attempt, this.options.retryBackoffMs);
        if (waited + wait > this.options.retryBudgetMs) throw error;   // the engine asks for longer than this read may wait
      }
      await new Promise((done) => setTimeout(done, wait));
      waited += wait;
    }
  }

  /** Refuse here what this client may not send (nothing: the engine answers an agent client for itself). */
  protected admit(_method: string, _path: string): void {}

  private async sendOnce(method: string, path: string, options: { query?: Record<string, string>; body?: unknown; timeoutMs?: number; headers?: Record<string, string> }): Promise<Answer> {
    const link = this.#link;
    if (!link.transport) await link.reconnect();
    this.admit(method, path);
    try {
      return await link.transport!.send(method, path, { ...options, owner: link.owner() });
    } catch (error) {
      if (error instanceof EngineNotRunning) { link.drop(); throw error; }
      if (!(error instanceof NotAuthorized || error instanceof EngineIdentityUnproven) || !link.token) throw error;
      link.drop();
      await link.reconnect();   // once: the engine may have restarted with a new key and record (proven again)
      if (!link.token) throw new NotAuthorized("the engine no longer accepts this program's key");
      return link.transport!.send(method, path, { ...options, owner: link.owner() });
    }
  }
}

/** The person's own program: every namespace. Build it with `connect()`. Without an owner key it may use (a sandbox
 * refused the key file, Windows, a key others can read, none) its `scope` is "agent": an agent's calls still go, and an
 * owner call throws `NotAuthorized` saying why (`ownerUnavailable`). */
export class Client extends AgentClient {
  readonly settings: ns.Settings;
  readonly approvals: ns.Approvals;
  declare readonly findings: ns.Findings;
  declare readonly agents: agentNs.Agents;
  readonly shields: shieldNs.Shields;
  readonly jobs: ns.Jobs;
  readonly protection: ns.Protection;
  readonly notifications: ns.Notifications;
  readonly activity: ns.Activity;
  readonly overview: ns.Overview;
  declare readonly permissions: ns.Permissions;
  declare readonly threats: ns.OwnerThreats;

  /** @internal Build it with `connect()`. */
  constructor(link: unknown) {
    super(link);
    this.settings = new ns.Settings(this);
    this.approvals = new ns.Approvals(this);
    this.shields = new shieldNs.Shields(this);
    this.jobs = new ns.Jobs(this);
    this.protection = new ns.Protection(this);
    this.notifications = new ns.Notifications(this);
    this.activity = new ns.Activity(this);
    this.overview = new ns.Overview(this);
  }

  protected override makeFindings(): ns.Findings { return new ns.Findings(this); }
  protected override makeAgents(): agentNs.Agents { return new agentNs.Agents(this); }
  protected override admit(method: string, path: string): void {
    if (this.scope === "owner" || !ns.ownerOnly(method, path)) return;
    const why = this.ownerUnavailable || `no owner key this program may use in ${this.home}`;
    throw new NotAuthorized(`${method} ${path} needs Blackbox's owner key: ${why}`, { baseUrl: this.engineUrl });
  }

  protected override makePermissions(): ns.Permissions { return new ns.Permissions(this); }
  protected override makeThreats(): ns.OwnerThreats { return new ns.OwnerThreats(this); }
}

/**
 * Connect to the local engine: a `Client` (`scope` "owner" when this program holds the owner key), or with `asAgent` an
 * `AgentClient` that never reads it.
 * Never throws because no engine answers, or because it is still starting: the client's `running` is false, `health()` says
 * "off", `check()` follows `onUnavailable`, and any other call connects then or throws `EngineNotRunning`.
 * An engine that answers but can not prove itself, or is too old, IS an error here.
 */
// WHY overloads: the owner's calls (`bb.settings`, `bb.approvals`) must type-check from the plain `connect()` the
// docs show, and they do at run time too: it always resolves to a Client (agent scope without a usable key, its owner
// calls NotAuthorized). `asAgent: true` is typed as the agent client it always is, and a plain boolean as either.
export async function connect(options: ConnectOptions & { asAgent: true }): Promise<AgentClient>;
export async function connect(options?: ConnectOptions & { asAgent?: false }): Promise<Client>;
export async function connect(options?: ConnectOptions): Promise<Client | AgentClient>;
export async function connect(options: ConnectOptions = {}): Promise<AgentClient> {
  await loadPlatformCode();   // the listener proof's OS code, loaded before any proof a caller makes (listener.ts)
  const env = options.env ?? process.env;
  const link = new Link(discovery.homeFrom(options.home, env), discovery.portFrom(options.port, env),
                        options.asAgent ?? false, settle(options), env);
  try {
    await link.reconnect();
  } catch (error) {
    // Down, not answering, or still starting (its start window): a client anyway, which connects on its next call.
    // The reason is recorded by reconnect().
    if (!NOT_CONNECTED_WHY.some(([kind]) => error instanceof kind)) throw error;
    link.ownerExpected = !link.asAgent && link.home !== null && discovery.readOwnerKey(link.home) !== "";
  }
  return link.asAgent ? new AgentClient(link) : new Client(link);
}
