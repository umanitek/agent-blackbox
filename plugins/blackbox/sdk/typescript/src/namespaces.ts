/**
 * The namespaces of a client: `bb.findings`, `bb.settings`, `bb.permissions` and the rest — the same
 * operations as the Python client's, camel-cased. Each is one v1 operation and resolves to the generated
 * records. A change the engine holds for the person resolves to a held `Change`, never an error;
 * `change.wait()` resends the same change once the person said yes.
 *
 *   const page = await bb.findings.recent({ limit: 20 });   // Page<Finding>
 *   let change = await bb.settings.update({ mode: "audit" });
 *   if (!change.applied) change = await change.wait({ timeoutMs: 120_000 });
 *
 * Not here on purpose: the assistant and per-shield actions.
 */

import { ApprovalDenied, ApprovalExpired, BY_CODE, EngineError } from "./errors.ts";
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

class Namespace {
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

export class Findings extends Namespace {
  recent(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.Finding>> {
    return this.fetchPage(op("findings.recent"), { limit: options.limit ?? 20, cursor: options.cursor });
  }
  get(id: string): Promise<m.Finding> { return this.fetchOne(op("findings.get", id)); }
  /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
   * program (else `ScopeRefused`). Owner only; every read is audited first. */
  occurrence(occurrence: string, options: { conversation?: boolean } = {}): Promise<m.FindingConversation> {
    return this.fetchOne(op("findings.occurrence", occurrence), { include: options.conversation ? "conversation" : undefined });
  }
  /** This machine's agent sessions for the Local graph tab, newest first, each with its events and threats; no
   * conversation text (read it by a threat's `occurrence` with `occurrence`). Owner only. */
  localGraph(options: { sessions?: number } = {}): Promise<m.LocalGraph> {
    return this.fetchOne(op("findings.local_graph"), { sessions: options.sessions ?? 60 });
  }
  /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
  watchSuggestion(occurrence: string): Promise<m.WatchSuggestion> {
    return this.fetchOne(op("findings.watch", occurrence));
  }
}

export class AgentPermissions extends Namespace {
  list(agent?: string): Promise<Page<m.Permission>> { return this.fetchPage(op("permissions.list"), { agent }); }
  requests(): Promise<Page<m.Ask>> { return this.fetchPage(op("permissions.requests")); }
  /** Ask the person for a permission this agent does not have. */
  request(capability: string, options: { what?: string; reason?: string } = {}): Promise<m.Ask> {
    return this.post(op("permissions.request"), { capability, what: options.what ?? "", reason: options.reason ?? "" });
  }
}

export class Permissions extends AgentPermissions {
  /** Tightening applies at once; loosening resolves to a held change. */
  set(capability: string, mode: "allow" | "ask" | "block",
      options: { agents?: string[]; project?: string | null; ports?: number[] } = {}): Promise<Change<Page<m.Permission>>> {
    return this.change(op("permissions.set"), { capability, mode, agents: options.agents ?? [], project: options.project ?? null,
                                                ...(options.ports?.length ? { ports: options.ports } : {}) }, true);
  }
  /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
   * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
  answer(askId: string, answer: "once" | "agent" | "all" | "always" | "deny", project = false): Promise<Change<m.Ask>> {
    return this.change(op("permissions.answer", askId), { answer, project });
  }
  /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
  heldBack(): Promise<Page<m.AskHeldBack>> { return this.fetchPage(op("permissions.held_back")); }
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
  acceptOpenPlace(place: string | { path?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.open_place_accept"), typeof place === "string" ? { path: place } : place);
  }
  clearOpenPlace(place: { path?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.open_place_clear"), place);
  }
  /** Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms). */
  stopForRestart(instance: string): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.stop_for_restart"), { instance });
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
  /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
  /** One page of a threat-graph tier (`public` or `community`) after the filters, with the totals of the whole filtered result. */
  browse(options: { tier?: "public" | "community"; limit?: number; offset?: number; category?: string; ecosystem?: string; search?: string } = {}): Promise<m.GraphPage> {
    const params: Record<string, string> = {};
    for (const [key, value] of Object.entries(options)) if (value !== undefined && value !== "") params[key] = String(value);
    return this.fetchOne(op("threats.browse"), params);
  }
  /** The community tier as this node holds it: its threats, corroboration, new today, contributing machines, this node's
   *  standing with the graph and whether it shares. */
  community(): Promise<m.CommunityStats> { return this.fetchOne(op("threats.community")); }
  rule(identifier: string): Promise<m.ThreatRule> { return this.fetchOne(op("threats.rule", identifier)); }
}

export class Settings extends Namespace {
  get(): Promise<m.Settings> { return this.fetchOne(op("settings.get")); }
  /** Lowering protection resolves to a held change (sharing consent is not a setting). */
  update(change: m.SettingsChange): Promise<Change<m.Settings>> {
    return this.change(op("settings.update"), Object.fromEntries(Object.entries(change).filter(([, value]) => value !== null && value !== undefined)));
  }
  /** Delete every kept prompt text now; it can not be undone (the entries, findings and audit trail stay). The
   * answer says only how many entries lost their text: read the state after with `agents.prompt_text`. */
  deletePromptText(): Promise<m.PromptTextDeleted> { return this.post(op("settings.delete_prompt_text"), {}); }
  /** The person's agent history to keep, a page at a time (oldest first, with its total); never a prompt's text. */
  exportHistory(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.ExportedInstance>> {
    return this.fetchPage(op("settings.export_history"), { limit: options.limit ?? 10, cursor: options.cursor ?? null });
  }
}

export class Approvals extends Namespace {
  waiting(): Promise<Page<m.Approval>> { return this.fetchPage(op("approvals.waiting")); }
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
    return this.post(op("approvals.answer", id), { approve: answer.approve === true, proof: String(answer.proof) });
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

/** The agent sessions a caller may read: code an agent runs gets only its own session and the sub-agents it started
 * (the engine scopes every answer); the person's programs get every one, through `Agents`. */
export class OwnAgents extends Namespace {
  /** The agent sessions running now (state "live") or ended ("ended", newest first); an agent sees only its own. */
  instances(options: { state?: "live" | "ended"; limit?: number; cursor?: string | null; wait?: number; agent?: string;
    project?: string; since?: number; until?: number; outcome?: "refused" | "too-late" | "stopped";
    kind?: "session" | "sub-agent" | "all" } = {}): Promise<Page<m.AgentInstance>> {
    return this.fetchPage(op("agents.instances"), { state: options.state ?? "live", limit: options.limit ?? 20,
      cursor: options.cursor, wait: options.wait, agent: options.agent, project: options.project, since: options.since,
      until: options.until, outcome: options.outcome, kind: options.kind });
  }
  instance(id: string): Promise<m.AgentInstance> { return this.fetchOne(op("agents.instance", id)); }
  /** An instance's timeline, oldest first, a page at a time; never a prompt's text. */
  actions(id: string, options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.AgentAction>> {
    return this.fetchPage(op("agents.instance_actions", id), { limit: options.limit ?? 50, cursor: options.cursor });
  }
}

export class Agents extends OwnAgents {
  list(): Promise<Page<m.Agent>> { return this.fetchPage(op("agents.list")); }
  /** What one profile (an agent and its config home, as `profiles()` lists it) runs under, from the real files. */
  profile(agent: string, home: string, project?: string): Promise<m.AgentProfileDetail> {
    return this.fetchOne(op("agents.profile"), { agent, home, project });
  }
  /** The agents and project folders a history view of one kind (session or sub-agent) offers to narrow by. */
  historyFacets(kind: "session" | "sub-agent" = "session"): Promise<m.AgentHistoryFacets> {
    return this.fetchOne(op("agents.history_facets"), { kind });
  }
  /** Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running. */
  profiles(): Promise<Page<m.AgentProfile>> { return this.fetchPage(op("agents.profiles")); }
  /** One process: whose agent session it is, its program, its code signer and its sandbox. */
  process(pid: number): Promise<m.AgentProcess> { return this.fetchOne(op("agents.process", Math.trunc(pid))); }
  /** Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session. */
  coverage(): Promise<Page<m.AgentCoverage>> { return this.fetchPage(op("agents.coverage")); }
  /** Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why. */
  /** Install a coding agent's hooks (`agent` as `coverage()` names it), or remove them: removing waits for the person. */
  setHooks(agent: string, on = true): Promise<Change<m.AgentHooksChanged>> {
    return this.change(op("agents.set_hooks", agent), { on });
  }
  /** What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and the
   * newer-than-tested notice. */
  map(): Promise<m.AgentMap> { return this.fetchOne(op("agents.map")); }
  unprotected(): Promise<Page<m.AgentUnprotectedRun>> { return this.fetchPage(op("agents.unprotected")); }
  protect(id: string, on = true): Promise<Change<m.Agent>> { return this.change(op("agents.protect", id), { on }); }
  /** Re-trust a developer's own agent (`custom:<name>`): the next use from your own program binds it again; waits for the person. */
  /** Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold
   * some; never a prompt's text (the switch itself is in the settings). */
  promptText(): Promise<m.PromptTextState> { return this.fetchOne(op("agents.prompt_text")); }
  forget(id: string): Promise<Change<m.Agent>> { return this.change(op("agents.forget", id), {}); }
  /** The Connected agents strip: one card per protected agent, whether it is active and its findings. */
  connected(): Promise<Page<m.ConnectedAgent>> { return this.fetchPage(op("agents.connected")); }
  /** Whether new agents are protected automatically, the agents not protected, and the recent automatic ones. */
  attachCoverage(): Promise<m.AgentAttachCoverage> { return this.fetchOne(op("agents.attach_coverage")); }
  /** Protect every agent, now and later (never one the person switched off): how many, and every error. A half that
   * failed is still an answer, not a thrown error: read `errors`. */
  protectAll(): Promise<m.AgentProtectAll> { return this.post(op("agents.protect_all"), {}); }
  rescan(): Promise<m.Job> { return this.post(op("agents.rescan"), {}); }
  /** A prompt the person chose to keep, as one timeline entry (`AgentAction.entry_id`), while the person's switch
   * allows this program (else `ScopeRefused`) and recording is on (else `NotFound`). */
  keptPrompt(id: string, entry: string): Promise<m.KeptPrompt> { return this.fetchOne(op("agents.kept_prompt", id), { entry }); }
  /** Several kept prompts of one instance in one read (up to 500 `AgentAction.entry_id` values): each that holds kept
   * text, in the order asked, under `keptPrompt`'s rules. */
  keptPrompts(id: string, entries: string[]): Promise<Page<m.KeptPrompt>> {
    return this.fetchPage(op("agents.kept_prompts", id), { entries: entries.join(",") });
  }
}


/** Network Shield: the machine, its internet traffic, SSH access and the freeze, the public lists, remote access.
 * Every call is the owner's. What turns protection down (approving a key, lowering SSH access, lifting a freeze,
 * accepting a list's new size, unlocking remote access, switching the automatic block off, unblocking an address)
 * waits for the person (`Change.wait`). `freezeMachine` freezes at the trusted level only, which the person can lift
 * themselves (a full freeze, which only the organisation can lift, is never a client's). */
export class NetworkShield extends Namespace {
  system(): Promise<m.SystemStatus> { return this.fetchOne(op("shields.network.system")); }
  traffic(): Promise<m.NetworkTraffic> { return this.fetchOne(op("shields.network.traffic")); }
  ssh(): Promise<m.SshAccessStatus> { return this.fetchOne(op("shields.network.ssh")); }
  freeze(): Promise<m.FreezeStatus> { return this.fetchOne(op("shields.network.freeze")); }
  lists(): Promise<Page<m.PublicList>> { return this.fetchPage(op("shields.network.lists")); }
  remote(): Promise<m.RemoteAccess> { return this.fetchOne(op("shields.network.remote")); }
  /** What is exposed on this machine: what listens for connections, what starts by itself, the tamper look. */
  exposure(): Promise<m.ExposureView> { return this.fetchOne(op("shields.network.exposure")); }
  /** How well this machine is set up: the score, each check and the fixes wanted and applied. */
  posture(): Promise<m.PostureView> { return this.fetchOne(op("shields.network.posture")); }
  /** Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person). */
  postureFix(fix: string, apply = true): Promise<Change<m.PostureFixes>> {
    return this.change(op("shields.network.posture_fix"), { fix, apply });
  }
  /** Ask the system protection helper for a fresh posture look (at once). */
  postureRefresh(): Promise<Change<m.PostureRefreshRequested>> { return this.change(op("shields.network.posture_refresh"), {}); }
  /** Switch the tamper guard on (at once) or off (while it is on, that waits for the person). */
  tamperGuard(on: boolean): Promise<Change<m.TamperGuardState>> { return this.change(op("shields.network.tamper_guard"), { on }); }
  /** The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names and
   * the shield's alerts. */
  overview(): Promise<m.NetworkOverview> { return this.fetchOne(op("shields.network.overview")); }
  /** What this machine knows of `ip`: the name DNS Shield saw it looked up as, and when; country and network are
   * "unknown" (Blackbox never asks an outside service). */
  address(ip: string): Promise<m.AddressInfo> { return this.fetchOne(op("shields.network.address"), { ip }); }
  /** The latest names the helper refused, newest first (at most `limit`, 300 at most). */
  blocks(limit = 100): Promise<Page<m.BlockedName>> { return this.fetchPage(op("shields.network.blocks"), { limit }); }
  /** Set SSH access's level (lowering it waits for the person) and/or remove stored approvals not in force. */
  sshSettings(options: { level?: string; removeUnreadable?: string[] }): Promise<Change<m.SshAccessStatus>> {
    return this.change(op("shields.network.ssh_settings"), { remove_unreadable: options.removeUnreadable ?? [],
                                                   ...(options.level !== undefined ? { level: options.level } : {}) });
  }
  /** Let the key with this SHA256 fingerprint log in as `users` (that waits for the person). */
  /** Let the key with this SHA256 fingerprint log in as `users`, under `label` ("" names it by the key's comment);
   * that waits for the person. */
  approveKey(fingerprint: string, users: string[] = [], label = ""): Promise<Change<m.SshAccessStatus>> {
    return this.change(op("shields.network.approve_key"), { fingerprint, users, ...(label ? { label } : {}) });
  }
  unapproveKey(fingerprint: string): Promise<Change<m.SshAccessStatus>> { return this.change(op("shields.network.unapprove_key"), { fingerprint }); }
  /** Remove a key from `user`'s authorized-keys file (the system protection helper does it). */
  removeKey(user: string, fingerprint: string): Promise<Change<m.SshKeyRemovalRequested>> { return this.change(op("shields.network.remove_key"), { user, fingerprint }); }
  /** Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
   * `reason` is shown with the freeze; `autoReleaseSeconds` lifts it by itself after that long (0 never). */
  freezeMachine(options: { reason?: string; autoReleaseSeconds?: number } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(op("shields.network.freeze_machine"), { reason: options.reason ?? "", auto_release_seconds: options.autoReleaseSeconds ?? 0 });
  }
  /** Lift the freeze: with the organisation's release code, or the person's own yes (that waits for them). */
  unfreeze(releaseCode?: string): Promise<Change<m.FreezeStatus>> {
    return this.change(op("shields.network.unfreeze"), releaseCode ? { by: "code", release_code: releaseCode } : { by: "local" });
  }
  /** Lift the freeze with the organisation's signed release: its ed25519 signature and the command, expiry and machine
   * it is bound to (that waits for the person). */
  unfreezeSigned(signatureHex: string, options: { commandId?: string; expiresAt?: number; machineId?: string } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(op("shields.network.unfreeze"), { by: "organisation", signature_hex: signatureHex, command_id: options.commandId ?? "",
                                                  expires_at: options.expiresAt ?? 0, machine_id: options.machineId ?? "" });
  }
  /** Accept a public list's new size (that waits for the person); the change's value is every list. */
  acceptListSize(list: string): Promise<Change<Page<m.PublicList>>> { return this.change(op("shields.network.accept_list_size"), { list }, true); }
  /** Lock or unlock remote access, switch the automatic block on or off, and/or set its rules (`failures` failed logins
   * within `windowMinutes` block an address for `blockMinutes`); unlocking, off and a looser rule wait for the person. */
  remoteSettings(options: { lock?: boolean; autoBlock?: boolean; failures?: number; windowMinutes?: number;
                            blockMinutes?: number }): Promise<Change<m.RemoteLock>> {
    const fields: [string, unknown][] = [["lock", options.lock], ["brute_force_enabled", options.autoBlock],
      ["brute_force_failures", options.failures], ["brute_force_window_minutes", options.windowMinutes],
      ["brute_force_block_minutes", options.blockMinutes]];
    return this.change(op("shields.network.remote_settings"),
                       Object.fromEntries(fields.filter(([, value]) => value !== undefined)));
  }
  /** End a live remote session (its `RemoteSession.id`): at once, the system protection helper ends it. */
  endSession(sessionId: string): Promise<Change<m.SessionEndRequested>> {
    return this.change(op("shields.network.end_session"), { session_id: sessionId });
  }
  /** Refuse `ip` inbound for `minutes` (5 to 10080): at once, it only protects more. */
  blockAddress(ip: string, minutes = 60): Promise<Change<m.RemoteLock>> {
    return this.change(op("shields.network.block_address"), { ip, minutes });
  }
  /** Unblock an address the automatic block blocked (that waits for the person). */
  unblock(ip: string): Promise<Change<m.RemoteLock>> { return this.change(op("shields.network.unblock"), { ip }); }
}

/** File Shield: the files and folders protected from agents, its refusals and real-time changes, and the OS sandbox.
 * Every call is the owner's. Protecting is at once; stopping protection waits for the person (`Change.wait`). */
export class FileShield extends Namespace {
  protected(): Promise<Page<m.ProtectedItem>> { return this.fetchPage(op("shields.files.protected")); }
  /** Protect one more file or folder (from `~/` or `/`); the change's value is the protected list. */
  protect(path: string): Promise<Change<Page<m.ProtectedItem>>> { return this.change(op("shields.files.protect"), { path }, true); }
  /** Stop protecting a file or folder: it turns protection down, so it waits for the person. */
  unprotect(path: string): Promise<Change<Page<m.ProtectedItem>>> { return this.change(op("shields.files.unprotect"), { path }, true); }
  refusals(limit = 50): Promise<Page<m.FileRefusal>> { return this.fetchPage(op("shields.files.refusals"), { limit }); }
  /** The real-time changes after `cursor`; read on from the page's `next_cursor` (also when it is empty). */
  changes(cursor?: string): Promise<Page<m.FileChange>> { return this.fetchPage(op("shields.files.changes"), { cursor }); }
  sandbox(): Promise<m.SandboxStatus> { return this.fetchOne(op("shields.files.sandbox")); }
  /** Relaunch GUI editor `app` (`cursor` | `windsurf`) inside the sandbox. */
  openInSandbox(app: string): Promise<Change<m.SandboxOpened>> { return this.change(op("shields.files.open"), { app }); }
}

export class Shields extends Namespace {
  readonly network: NetworkShield;
  readonly files: FileShield;
  constructor(c: Requester) { super(c); this.network = new NetworkShield(c); this.files = new FileShield(c); }
  list(): Promise<Page<m.ShieldStatus>> { return this.fetchPage(op("shields.list")); }
  get(id: string): Promise<m.ShieldStatus> { return this.fetchOne(op("shields.get", id)); }
  /** The shield's local events report, newest first (never the person's request in a list). */
  events(id: string): Promise<Page<m.ShieldEvent>> { return this.fetchPage(op("shields.events", id)); }
  /** One event whole (the person's request and its story, which never quotes it) by its `event_id`, while the person's
   * conversation-text switch allows this program (else `ScopeRefused`). */
  event(id: string, eventId: string): Promise<m.ShieldEvent> { return this.fetchOne(op("shields.event", id), { event: eventId }); }
  /** What installed add-ons serve on this shield: each addition's method, query names and data's JSON Schema. */
  additions(id: string): Promise<Page<m.ShieldAdditionInfo>> { return this.fetchPage(op("shields.additions", id)); }
  /** Read addition `name` (it only reads); `params` are its own query names (the listing's). Its `data` is the add-on's
   * record as JSON: decode it with your own type or the listing's schema. */
  addition(id: string, name: string, params: Record<string, string> = {}): Promise<m.ShieldAddition> {
    return this.fetchOne(op("shields.addition", id), { ...params, name });
  }
  /** Send `body` (the add-on's own) to addition `name`; one that may turn protection down waits for the person. */
  changeAddition(id: string, name: string, body: Record<string, unknown>): Promise<Change<m.ShieldAddition>> {
    return this.change(op("shields.change_addition", id), { name, body });
  }
  /** The shield's settings form (its fields, the engage switch first) and its saved values. */
  settings(id: string): Promise<m.ShieldSettingsForm> { return this.fetchOne(op("shields.settings", id)); }
  /** Switch the shield on or off and/or replace some fields' values (by key), or remove stored entries not in force
   * (by key, their text). What is not named is kept; turning protection down waits for the person. */
  updateSettings(id: string, options: { enabled?: boolean; values?: Record<string, string[]>; removeUnreadable?: Record<string, string[]> }): Promise<Change<m.ShieldSettingsForm>> {
    const pairs = (found: Record<string, string[]> = {}) => Object.entries(found).map(([key, values]) => ({ key, values }));
    return this.change(op("shields.update_settings", id), { values: pairs(options.values), remove_unreadable: pairs(options.removeUnreadable),
                                                                ...(options.enabled !== undefined ? { enabled: options.enabled } : {}) });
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
  recent(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.ActivityEntry>> {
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
  set(stopped: boolean): Promise<Change<m.ProtectionState>> { return this.change(op("protection.set"), { stopped }); }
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
