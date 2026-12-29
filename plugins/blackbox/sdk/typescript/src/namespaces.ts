/**
 * The namespaces of a client: `bb.findings`, `bb.settings`, `bb.permissions` and the rest — the same
 * operations as the Python client's, camel-cased. Each is one v1 operation and resolves to the generated
 * records. A change the engine holds for the person resolves to a held `Change`, never an error;
 * `change.wait()` resends the same change once the person said yes.
 *
 *   const page = await bb.findings.list({ limit: 20 });     // Page<Finding>
 *   let change = await bb.settings.set({ mode: "audit" });
 *   if (!change.applied) change = await change.wait({ timeoutMs: 120_000 });
 *
 * The agents and their sessions are in `agent_namespaces.ts`, every shield in `shield_namespaces.ts`; the layout (one
 * subject per place, every shield under `bb.shields`) is held by `plugins/blackbox/sdk/placement.json`.
 *
 * Not here on purpose: the assistant.
 */

import { ApprovalDenied, ApprovalExpired, BY_CODE, EngineError } from "./errors.ts";
import { aSwitch } from "./arguments.ts";
import type * as m from "./generated/models.ts";
import { ROUTES } from "./generated/models.ts";
import { DECODERS, decodeApproval } from "./generated/decode.ts";
import { HELD, type Answer } from "./wire.ts";

export const POLL_MS = 500;

/** Each v1 operation's route by its id: the generated `ROUTES` is the one place a method and path are written (S1). */
const BY_OPERATION = new Map(ROUTES.map((route) => [route.operation, route]));

/** Where one call goes: the route's method, its path with the id filled in, and the record it answers with. */
export interface Target { method: string; path: string; response: string }

/** The method and path of `operation` (the generated `ROUTES`), its `{id}` filled with `id` as one encoded segment.
 * An operation the table does not have, an id missing, or one given to a route without one, throws. */
export function op(operation: string, id?: string | number): Target {
  const route = BY_OPERATION.get(operation);
  if (!route) throw new Error(`no v1 operation ${operation}`);
  if (route.path.includes("{id}") !== (id !== undefined)) throw new Error(`${operation} ${id === undefined ? "needs" : "takes no"} id`);
  return { method: route.method, path: id === undefined ? route.path : route.path.replace("{id}", encodeURIComponent(String(id))),
           response: route.response };
}

/** Each route with the pattern its filled-in path matches (an id is one segment): for telling which calls need the owner. */
const PATTERNS = ROUTES.map((route) => ({
  route, pattern: new RegExp("^" + route.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace("\\{id\\}", "[^/]+") + "$"),
}));

/** True when the call `method` `path` is a route only the owner may use (no route it matches lets an agent in). A path
 * no route matches is the engine's to answer, so it is not owner-only here (the Python client's `_owner_only`). */
export function ownerOnly(method: string, path: string): boolean {
  const scopes = PATTERNS.filter(({ route, pattern }) => route.method === method && pattern.test(path)).map(({ route }) => route.scopes);
  return scopes.length > 0 && scopes.every((each) => !each.includes("agent"));
}

/** *body* decoded as the record *target* answers with (`decode.ts`): defaults filled, nested records decoded, a newer
 * engine's extra fields kept, a missing required field an `EngineError` (S2: the answer is decoded, never cast). */
function decoded<T>(target: Target, body: unknown): T {
  const decode = DECODERS[target.response];
  if (!decode) throw new EngineError(`no decoder for ${target.response}`);
  return decode(body) as T;
}

/** What a namespace needs from its client. */
export interface Requester {
  request(method: string, path: string, options?: { query?: Record<string, string>; body?: unknown; timeoutMs?: number }): Promise<Answer>;
}

export interface Page<T> {
  items: readonly T[];
  nextCursor: string | null;
  /** How many there are in all, when the engine can tell it exactly (the owner's findings); else null. */
  total: number | null;
  /** The next page of the same list, or null when this is the last one. A page holding a cursor it can not follow
   * (an events page: the log never ends; a change's answer) throws `PageNotFollowable` saying what to do instead,
   * never null: null would read as "that was all". */
  nextPage(): Promise<Page<T> | null>;
  /** Every item from this page on, asking for each next page as the last one runs out (auto-paging):
   * `for await (const finding of page.iterAll())`. An engine that gives a cursor twice throws `EngineError`. */
  iterAll(): AsyncIterable<T>;
}

/** This page holds a cursor the page itself can not follow; the message says what to do instead (for events:
 * `bb.events.stream()`, or `read({ cursor: page.nextCursor })`). A use of the client, not an engine failure. */
export class PageNotFollowable extends Error { override name = "PageNotFollowable"; }

/** A page of `items`; `fetch` asks the same list again from a cursor; `instead` says what to do for a page with a
 * cursor and no `fetch`. */
export function makePage<T>(items: readonly T[], nextCursor: string | null, total: number | null,
                            fetch?: (cursor: string) => Promise<Page<T>>, instead = ""): Page<T> {
  const self: Page<T> = {
    items, nextCursor, total,
    nextPage: async () => {
      if (nextCursor === null) return null;
      if (!fetch) throw new PageNotFollowable(instead || "this page was not read from a list the client can ask again");
      return fetch(nextCursor);
    },
    async *iterAll() {
      const seen = new Set<string>();
      for (let current: Page<T> | null = self; current; current = await current.nextPage()) {
        yield* current.items;
        if (current.nextCursor !== null && seen.has(current.nextCursor)) {
          throw new EngineError(`the engine gave the cursor ${JSON.stringify(current.nextCursor)} twice`);
        }
        if (current.nextCursor !== null) seen.add(current.nextCursor);
      }
    },
  };
  return self;
}

/** The result of a change: applied with its new `value`, or held with its `approval`. */
export class Change<T> {
  constructor(
    readonly applied: boolean,
    readonly value: T | null,
    readonly approval: m.Approval | null,
    private readonly ask?: (id: string) => Promise<m.Approval>,
    private readonly resend?: () => Promise<Change<T>>,
    /** True when the engine answered this change's FIRST outcome again (its Idempotency-Key was seen): not applied twice. */
    readonly replayed = false,
  ) {}

  /** Wait for the person: resend the same change once they said yes; throw `ApprovalDenied` or
   * `ApprovalExpired` when they said no or it ran out; resolve to this held change when time is up. */
  async wait(options: { timeoutMs?: number; pollMs?: number } = {}): Promise<Change<T>> {
    if (this.applied || !this.approval || !this.ask || !this.resend) return this;
    const deadline = Date.now() + (options.timeoutMs ?? 120_000);
    for (;;) {
      const { state } = await this.ask(this.approval.id);
      if (state === "approved") return this.resend();
      if (state === "denied") throw new ApprovalDenied(`the person refused: ${this.approval.summary ?? ""}`);
      if (state === "expired") throw new ApprovalExpired(`nobody answered in time: ${this.approval.summary ?? ""}`);
      if (Date.now() >= deadline) return this;
      await new Promise((done) => setTimeout(done, options.pollMs ?? POLL_MS));
    }
  }
}

function query(values: Record<string, string | number | null | undefined>): Record<string, string> {
  return Object.fromEntries(Object.entries(values).filter(([, value]) => value !== null && value !== undefined)
    .map(([key, value]) => [key, String(value)]));
}

function page<T>(answer: Answer, target: Target, fetch?: (cursor: string) => Promise<Page<T>>): Page<T> {
  const body = (answer.body ?? {}) as { items?: unknown[]; next_cursor?: string | null; total?: unknown };
  const items = (Array.isArray(body.items) ? body.items : []).map((item) => decoded<T>(target, item));
  return makePage(items, body.next_cursor ?? null,
                  typeof body.total === "number" && Number.isInteger(body.total) ? body.total : null, fetch);
}

/** @internal The base of every namespace: one request to an operation, decoded. Not for programs. */
export class Namespace {
  constructor(protected readonly c: Requester) {}

  /** One read. WHY the longer timeout: a read that waits (a long-poll: `wait` seconds in its query) is answered only once
   * something changes or the wait is up, so its own timeout is that wait plus the client's (as the event stream's read
   * is), for every such read at once. */
  private read(target: Target, values: Record<string, string | number | null | undefined>): Promise<Answer> {
    const wait = Number(values.wait ?? 0);
    const own = (this.c as { options?: { timeoutMs?: number } }).options?.timeoutMs;
    const timeoutMs = wait > 0 && own !== undefined ? wait * 1000 + own : undefined;
    return this.c.request(target.method, target.path, { query: query(values), ...(timeoutMs ? { timeoutMs } : {}) });
  }

  protected async fetchOne<T>(target: Target, values: Record<string, string | number | null | undefined> = {}): Promise<T> {
    return decoded<T>(target, (await this.read(target, values)).body);
  }

  protected async fetchPage<T>(target: Target, values: Record<string, string | number | null | undefined> = {}): Promise<Page<T>> {
    return page<T>(await this.read(target, values), target, (cursor) => this.fetchPage<T>(target, { ...values, cursor }));
  }

  protected async post<T>(target: Target, body: unknown): Promise<T> {
    return decoded<T>(target, (await this.c.request(target.method, target.path, { body })).body);
  }

  protected async change<T>(target: Target, body: unknown, many = false): Promise<Change<T>> {
    const answer = await this.c.request(target.method, target.path, { body });
    if (answer.status === HELD) {
      const approval = decodeApproval((answer.body as { approval?: unknown } | null)?.approval);
      return new Change<T>(false, null, approval,
        (id) => this.fetchOne<m.Approval>(op("approvals.get", id)),
        () => this.change<T>(target, body, many));
    }
    return new Change<T>(true, (many ? page(answer, target) : decoded(target, answer.body)) as T, null, undefined, undefined,
                         answer.replayed === true);
  }
}

/** What Blackbox found, newest first (an agent sees only its own). */
export class AgentFindings extends Namespace {
  list(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.Finding>> {
    return this.fetchPage(op("findings.recent"), { limit: options.limit ?? 20, cursor: options.cursor });
  }
  get(id: string): Promise<m.Finding> { return this.fetchOne(op("findings.get", id)); }
}

/** Every finding (the person's programs), and the calls about one occurrence of a finding. */
export class Findings extends AgentFindings {
  /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
   * program (else `ScopeRefused`). Owner only; every read is audited first. */
  occurrence(occurrence: string, options: { conversation?: boolean } = {}): Promise<m.FindingConversation> {
    return this.fetchOne(op("findings.occurrence", occurrence), { include: options.conversation ? "conversation" : undefined });
  }
  /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
  watchSuggestion(occurrence: string): Promise<m.WatchSuggestion> {
    return this.fetchOne(op("findings.watch", occurrence));
  }
}

/** An agent's own asks: listing them, and asking the person for a permission it does not have. */
export class AgentAsks extends Namespace {
  list(): Promise<Page<m.Ask>> { return this.fetchPage(op("permissions.requests")); }
  /** Ask the person for a permission this agent does not have. */
  request(capability: string, options: { what?: string; reason?: string } = {}): Promise<m.Ask> {
    return this.post(op("permissions.request"), { capability, what: options.what ?? "", reason: options.reason ?? "" });
  }
}

/** Every agent's asks (the person's programs): answering them, and the ones held back. */
export class Asks extends AgentAsks {
  /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
   * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
  answer(askId: string, answer: "once" | "agent" | "all" | "always" | "deny",
         options: { project?: boolean } = {}): Promise<Change<m.Ask>> {
    return this.change(op("permissions.answer", askId), { answer, project: options.project === true });
  }
  /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
  heldBack(): Promise<Page<m.AskHeldBack>> { return this.fetchPage(op("permissions.held_back")); }
}

/** An agent's own permissions; its asks are the part `asks`. */
export class AgentPermissions extends Namespace {
  readonly asks: AgentAsks;
  /** @internal `asks`: the person's client passes the owner's part (`Permissions`). */
  constructor(c: Requester, asks: AgentAsks = new AgentAsks(c)) { super(c); this.asks = asks; }
  list(options: { agent?: string } = {}): Promise<Page<m.Permission>> {
    return this.fetchPage(op("permissions.list"), { agent: options.agent });
  }
}

/** Every agent's permissions: tightening applies at once, loosening resolves to a held change. Its asks are the part
 * `asks` (answering them, the ones held back). */
export class Permissions extends AgentPermissions {
  declare readonly asks: Asks;
  constructor(c: Requester) { super(c, new Asks(c)); }
  /** Tightening applies at once; loosening resolves to a held change. */
  set(capability: string, mode: "allow" | "ask" | "block",
      options: { agents?: string[]; project?: string | null; ports?: number[] } = {}): Promise<Change<Page<m.Permission>>> {
    return this.change(op("permissions.set"), { capability, mode, agents: options.agents ?? [], project: options.project ?? null,
                                                ...(options.ports?.length ? { ports: options.ports } : {}) }, true);
  }
  /** The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a
   * restart and the lists no setting relaxes — for every agent, or one agent and/or one project. */
  catalogue(options: { agent?: string; project?: string } = {}): Promise<m.PermissionCatalogue> {
    return this.fetchOne(op("permissions.catalogue"), { agent: options.agent, project: options.project });
  }
  /** Remove one rule (by its words, or an unreadable stored row by `row`); removing a block waits for the person. */
  clear(rule: { permission?: string; agent?: string; project?: string; target?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.clear"), rule);
  }
  /** Keep folder `path` from agents: `none` (no read, no write) or `read` (read only), for one agent and/or one
   * project ("" = every one). A new rule and a narrowing apply at once; a widening (none -> read) waits for the person. */
  setFolder(path: string, access: "none" | "read",
            scope: { agent?: string; project?: string } = {}): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.folders_set"), { path, access, agent: scope.agent ?? "", project: scope.project ?? "" });
  }
  clearFolder(rule: { path?: string; agent?: string; project?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.folders_clear"), rule);
  }
  /** Accept a place this machine could not close to agents as open (that waits for the person). */
  acceptOpenPlace(place: { path?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.open_place_accept"), place);
  }
  clearOpenPlace(place: { path?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.open_place_clear"), place);
  }
}

export class Threats extends Namespace {
  status(): Promise<m.ThreatStatus> { return this.fetchOne(op("threats.status")); }
  /** What the graph says about one exact value (a domain, an address, a package). */
  lookup(value: string): Promise<m.ThreatMatch> { return this.fetchOne(op("threats.lookup"), { value }); }
}

export class OwnerThreats extends Threats {
  sync(): Promise<m.Job> { return this.post(op("threats.sync"), {}); }
  /** Accept that verified records the node listed before are gone; it waits for the person. */
  acceptListing(): Promise<Change<m.ListingAccepted>> { return this.change(op("threats.accept_listing"), {}); }
  /** One page of a threat-graph tier (`public` or `community`) after the filters, with the totals of the whole filtered result. */
  browse(options: { tier?: "public" | "community"; limit?: number; offset?: number; category?: string; ecosystem?: string; search?: string } = {}): Promise<m.GraphPage> {
    const params: Record<string, string> = {};
    for (const [key, value] of Object.entries(options)) if (value !== undefined && value !== "") params[key] = String(value);
    return this.fetchOne(op("threats.browse"), params);
  }
  /** The community tier as this node holds it: its threats, corroboration, new today, contributing machines, this node's
   *  standing with the graph and whether it shares. */
  community(): Promise<m.CommunityStats> { return this.fetchOne(op("threats.community")); }
  /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
  rule(identifier: string): Promise<m.ThreatRule> { return this.fetchOne(op("threats.rule", identifier)); }
}

/** The protection settings, the owner's (sharing consent is not one of them). */
export class Settings extends Namespace {
  get(): Promise<m.Settings> { return this.fetchOne(op("settings.get")); }
  /** Change the named settings; a field left out stays as it is. Lowering protection resolves to a held change.
   * `notifications`: only the policy fields it names change. `conversationText`: who may read the conversation text
   * Blackbox keeps ("off", "this-dashboard" or "on"). `categories`: the detection categories to change, each by its key.
   * `protectedPaths`: the WHOLE list of protected file paths (it replaces the saved one). `historyDays`: how long the
   * agent history is kept (1-365). The rest as the Python client's `settings.set`. */
  set(options: SettingsOptions): Promise<Change<m.Settings>> {
    const wire: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(options)) {
      if (value !== null && value !== undefined) wire[name.replace(/[A-Z]/g, (letter) => "_" + letter.toLowerCase())] = value;
    }
    return this.change(op("settings.update"), wire);
  }
}

/** `settings.set`'s options: the settings change's fields, camel-cased (`m.SettingsChange` on the wire). */
export interface SettingsOptions {
  mode?: string;
  blockSeverity?: string;
  notifications?: m.NotificationPolicyChange;
  conversationText?: string;
  autoAttach?: boolean;
  recordPromptText?: boolean;
  historyDays?: number;
  categories?: readonly m.CategoryChange[];
  protectedPaths?: readonly string[];
  discover?: boolean;
  osvLookup?: boolean;
  communitySandbox?: boolean;
  reportMinSeverity?: string;
}

export class Approvals extends Namespace {
  /** The changes waiting for the person's yes. */
  list(): Promise<Page<m.Approval>> { return this.fetchPage(op("approvals.waiting")); }
  get(id: string): Promise<m.Approval> { return this.fetchOne(op("approvals.get", id)); }
  /** `blackbox approve`'s first step: a one-time challenge root proves from the person's own terminal. */
  challenge(id: string): Promise<m.ApprovalChallenge> { return this.post(op("approvals.challenge", id), {}); }
  /** Its second step: approved only when root wrote the challenge (refused: `ApprovalDenied`). */
  confirm(id: string): Promise<m.Approval> { return this.post(op("approvals.confirm", id), {}); }
  /**
   * A companion app's answer: `proof` is the hex HMAC-SHA256, with its paired key, of
   * `<approve|deny>:<id>:<route>:<bodySha256>` (the held change's own fields). Answered only from the companion app
   * the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
   */
  answer(id: string, answer: { approve: boolean; proof: string }): Promise<m.Approval> {
    return this.post(op("approvals.answer", id), { approve: aSwitch("approve", answer.approve), proof: String(answer.proof) });
  }
  /** Whether a companion app's key is paired, and where the person can confirm a held change. */
  pairing(): Promise<m.Pairing> { return this.fetchOne(op("approvals.pairing")); }
  /**
   * Pair a companion app's `key` (64 hex characters). With `proof`, the hex HMAC-SHA256 of `pair:<key>` made with the
   * key in force, it pairs at once; a first or fresh key is held for the person (`Change.approval`). Paired only from
   * the companion app the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
   */
  pair(key: string, options: { proof?: string } = {}): Promise<Change<m.Pairing>> {
    return this.change(op("approvals.pair"), { key: String(key), proof: String(options.proof ?? "") });
  }
}

/** The notifications a companion app shows instead of the plugin's own notifier: the feed, the delivery lease, the
 * delivered cursor and the notifier. Every call is the owner's; the policy (mutes, quiet hours, details) is read and
 * changed with `settings`. Hold the lease while showing (`lease(name, 30)`, renewed; `lease(name, 0)` when done), read
 * `feed({ wait: 25 })` and `markDelivered(feed.top)` once shown (the cursor never moves back). */
export class Notifications extends Namespace {
  /** The notices after `since` (default: after the delivered cursor, what nobody has shown yet), oldest first, at most
   * `limit`; with `wait` seconds (at most 25), the engine answers once one arrives or the time is up. */
  feed(options: { since?: number; limit?: number; wait?: number } = {}): Promise<m.NotificationFeed> {
    return this.fetchOne(op("notifications.feed"), { since: options.since, limit: options.limit ?? 100, wait: options.wait || undefined });
  }
  /** `holder` (this app's name) shows the notifications for `seconds` (at most 120; 0 gives the lease up): the plugin's
   * own notifier is silent meanwhile. A later claim by another app takes the lease over. The first claim waits for the
   * person (`Change.approval`) unless this is the companion app they paired; once they confirmed it, this process renews
   * at once. While it waits, Blackbox goes on showing the notifications. */
  lease(holder: string, seconds: number): Promise<Change<m.NotificationLease>> { return this.change(op("notifications.lease"), { holder, seconds }); }
  /** The feed is shown up to `seq`; the cursor moves forward only, never past the feed's top. From a program that may not
   * show the notifications, passing one nobody has shown waits for the person. */
  markDelivered(seq: number): Promise<Change<m.DeliveredCursor>> { return this.change(op("notifications.delivered"), { seq }); }
  notifier(): Promise<m.NotifierState> { return this.fetchOne(op("notifications.notifier")); }
  /** Hand one harmless notification to the system now; `sent` only when the system took it. */
  test(): Promise<m.NotificationTest> { return this.post(op("notifications.test"), {}); }
  /** The person asked to be notified (call it from their click): the system asks them once. */
  allow(): Promise<m.NotifierState> { return this.post(op("notifications.allow"), {}); }
}

/** The activity trail, the owner's: each hook event's time, agent, tool and call id, the hook's decision and its
 * findings' titles — never a prompt, a tool's input or output, or a command. */
export class Activity extends Namespace {
  /** One page, newest first; `total` is how many entries there are in all. */
  list(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.ActivityEntry>> {
    return this.fetchPage(op("activity.recent"), { limit: options.limit ?? 20, cursor: options.cursor });
  }
}

/** The overview, the owner's: the agent actions checked in the last 24 hours, Network Shield's enforcer, the health
 * items `blackbox status` prints and the threat ruleset's age (seconds; null when it was never synced). */
export class Overview extends Namespace {
  get(): Promise<m.Overview> { return this.fetchOne(op("overview.get")); }
}

/** The person's Stop: whether Blackbox is stopped, and stopping it (that waits for the person) or starting it. */
export class Protection extends Namespace {
  get(): Promise<m.ProtectionState> { return this.fetchOne(op("protection.get")); }
  set(options: { stopped: boolean }): Promise<Change<m.ProtectionState>> {
    return this.change(op("protection.set"), { stopped: aSwitch("stopped", options.stopped) });
  }
}

/** How often `jobs.wait` asks at most, after its first quick asks (milliseconds). */
export const MAX_JOB_POLL_MS = 5000;

/** How `jobs.watch` and `jobs.wait` follow a job: the time it may take, the first pause (doubled each time up to
 * `maxPollMs`: a backoff), and, for `wait`, a callback with each new state. */
export interface JobWait { timeoutMs?: number; pollMs?: number; maxPollMs?: number; onProgress?: (job: m.Job) => void }

/** Long calls running in the engine: read one, or follow it to its end with its progress. */
export class Jobs extends Namespace {
  get(id: string): Promise<m.Job> { return this.fetchOne(op("jobs.get", id)); }

  /** Each new state of the job (its state, `progress` or `message` changed) until it ends or the time passes. */
  async *watch(id: string, options: JobWait = {}): AsyncGenerator<m.Job> {
    const deadline = Date.now() + (options.timeoutMs ?? 60_000), maxPoll = options.maxPollMs ?? MAX_JOB_POLL_MS;
    let wait = options.pollMs ?? POLL_MS, seen = "";
    for (;;) {
      const job = await this.get(id);
      const now = JSON.stringify([job.state, job.progress ?? null, job.message ?? ""]);
      if (now !== seen) { seen = now; yield job; }
      const left = deadline - Date.now();
      if (job.state !== "running" || left <= 0) return;
      await new Promise((done) => setTimeout(done, Math.min(wait, left)));
      wait = Math.min(maxPoll, wait * 2);
    }
  }

  /** Follow the job and resolve to it done; `onProgress` gets each new state. A failed job throws its typed error
   * (its `error_code`). When the time passes first, it resolves to the job still `running`. A job the engine no longer
   * knows (it restarted) is `NotFound`. */
  async wait(id: string, options: JobWait = {}): Promise<m.Job> {
    let last: m.Job | undefined;
    for await (const job of this.watch(id, options)) { last = job; options.onProgress?.(job); }
    if (last!.state === "failed") {
      const code = last!.error_code ?? "internal";
      throw new (BY_CODE[code] ?? EngineError)(`the job ${last!.kind || id} failed (${code})`, { code });
    }
    return last!;
  }
}
