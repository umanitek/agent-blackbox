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
import type * as m from "./generated/models.ts";
import { type Answer } from "./wire.ts";
export declare const POLL_MS = 500;
/** Where one call goes: the route's method, its path with the id filled in, and the record it answers with. */
export interface Target {
    method: string;
    path: string;
    response: string;
}
/** The method and path of `operation` (the generated `ROUTES`), its `{id}` filled with `id` as one encoded segment.
 * An operation the table does not have, an id missing, or one given to a route without one, throws. */
export declare function op(operation: string, id?: string | number): Target;
/** True when the call `method` `path` is a route only the owner may use (no route it matches lets an agent in). A path
 * no route matches is the engine's to answer, so it is not owner-only here (the Python client's `_owner_only`). */
export declare function ownerOnly(method: string, path: string): boolean;
/** What a namespace needs from its client. */
export interface Requester {
    request(method: string, path: string, options?: {
        query?: Record<string, string>;
        body?: unknown;
        timeoutMs?: number;
    }): Promise<Answer>;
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
export declare class PageNotFollowable extends Error {
    name: string;
}
/** A page of `items`; `fetch` asks the same list again from a cursor; `instead` says what to do for a page with a
 * cursor and no `fetch`. */
export declare function makePage<T>(items: readonly T[], nextCursor: string | null, total: number | null, fetch?: (cursor: string) => Promise<Page<T>>, instead?: string): Page<T>;
/** The result of a change: applied with its new `value`, or held with its `approval`. */
export declare class Change<T> {
    readonly applied: boolean;
    readonly value: T | null;
    readonly approval: m.Approval | null;
    private readonly ask?;
    private readonly resend?;
    /** True when the engine answered this change's FIRST outcome again (its Idempotency-Key was seen): not applied twice. */
    readonly replayed: boolean;
    constructor(applied: boolean, value: T | null, approval: m.Approval | null, ask?: ((id: string) => Promise<m.Approval>) | undefined, resend?: (() => Promise<Change<T>>) | undefined, 
    /** True when the engine answered this change's FIRST outcome again (its Idempotency-Key was seen): not applied twice. */
    replayed?: boolean);
    /** Wait for the person: resend the same change once they said yes; throw `ApprovalDenied` or
     * `ApprovalExpired` when they said no or it ran out; resolve to this held change when time is up. */
    wait(options?: {
        timeoutMs?: number;
        pollMs?: number;
    }): Promise<Change<T>>;
}
/** @internal The base of every namespace: one request to an operation, decoded. Not for programs. */
export declare class Namespace {
    protected readonly c: Requester;
    constructor(c: Requester);
    /** One read. WHY the longer timeout: a read that waits (a long-poll: `wait` seconds in its query) is answered only once
     * something changes or the wait is up, so its own timeout is that wait plus the client's (as the event stream's read
     * is), for every such read at once. */
    private read;
    protected fetchOne<T>(target: Target, values?: Record<string, string | number | null | undefined>): Promise<T>;
    protected fetchPage<T>(target: Target, values?: Record<string, string | number | null | undefined>): Promise<Page<T>>;
    protected post<T>(target: Target, body: unknown): Promise<T>;
    protected change<T>(target: Target, body: unknown, many?: boolean): Promise<Change<T>>;
}
/** What Blackbox found, newest first (an agent sees only its own). */
export declare class AgentFindings extends Namespace {
    list(options?: {
        limit?: number;
        cursor?: string | null;
    }): Promise<Page<m.Finding>>;
    get(id: string): Promise<m.Finding>;
}
/** Every finding (the person's programs), and the calls about one occurrence of a finding. */
export declare class Findings extends AgentFindings {
    /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
     * program (else `ScopeRefused`). Owner only; every read is audited first. */
    occurrence(occurrence: string, options?: {
        conversation?: boolean;
    }): Promise<m.FindingConversation>;
    /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
    watchSuggestion(occurrence: string): Promise<m.WatchSuggestion>;
}
/** An agent's own asks: listing them, and asking the person for a permission it does not have. */
export declare class AgentAsks extends Namespace {
    list(): Promise<Page<m.Ask>>;
    /** Ask the person for a permission this agent does not have. */
    request(capability: string, options?: {
        what?: string;
        reason?: string;
    }): Promise<m.Ask>;
}
/** Every agent's asks (the person's programs): answering them, and the ones held back. */
export declare class Asks extends AgentAsks {
    /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
     * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
    answer(askId: string, answer: "once" | "agent" | "all" | "always" | "deny", options?: {
        project?: boolean;
    }): Promise<Change<m.Ask>>;
    /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
    heldBack(): Promise<Page<m.AskHeldBack>>;
}
/** An agent's own permissions; its asks are the part `asks`. */
export declare class AgentPermissions extends Namespace {
    readonly asks: AgentAsks;
    /** @internal `asks`: the person's client passes the owner's part (`Permissions`). */
    constructor(c: Requester, asks?: AgentAsks);
    list(options?: {
        agent?: string;
    }): Promise<Page<m.Permission>>;
}
/** Every agent's permissions: tightening applies at once, loosening resolves to a held change. Its asks are the part
 * `asks` (answering them, the ones held back). */
export declare class Permissions extends AgentPermissions {
    readonly asks: Asks;
    constructor(c: Requester);
    /** Tightening applies at once; loosening resolves to a held change. */
    set(capability: string, mode: "allow" | "ask" | "block", options?: {
        agents?: string[];
        project?: string | null;
        ports?: number[];
    }): Promise<Change<Page<m.Permission>>>;
    /** The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a
     * restart and the lists no setting relaxes — for every agent, or one agent and/or one project. */
    catalogue(options?: {
        agent?: string;
        project?: string;
    }): Promise<m.PermissionCatalogue>;
    /** Remove one rule (by its words, or an unreadable stored row by `row`); removing a block waits for the person. */
    clear(rule: {
        permission?: string;
        agent?: string;
        project?: string;
        target?: string;
        row?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
    /** Keep folder `path` from agents: `none` (no read, no write) or `read` (read only), for one agent and/or one
     * project ("" = every one). A new rule and a narrowing apply at once; a widening (none -> read) waits for the person. */
    setFolder(path: string, access: "none" | "read", scope?: {
        agent?: string;
        project?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
    clearFolder(rule: {
        path?: string;
        agent?: string;
        project?: string;
        row?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
    /** Accept a place this machine could not close to agents as open (that waits for the person). */
    acceptOpenPlace(place: {
        path?: string;
        row?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
    clearOpenPlace(place: {
        path?: string;
        row?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
}
export declare class Threats extends Namespace {
    status(): Promise<m.ThreatStatus>;
    /** What the graph says about one exact value (a domain, an address, a package). */
    lookup(value: string): Promise<m.ThreatMatch>;
}
export declare class OwnerThreats extends Threats {
    sync(): Promise<m.Job>;
    /** Accept that verified records the node listed before are gone; it waits for the person. */
    acceptListing(): Promise<Change<m.ListingAccepted>>;
    /** One page of a threat-graph tier (`public` or `community`) after the filters, with the totals of the whole filtered result. */
    browse(options?: {
        tier?: "public" | "community";
        limit?: number;
        offset?: number;
        category?: string;
        ecosystem?: string;
        search?: string;
    }): Promise<m.GraphPage>;
    /** The community tier as this node holds it: its threats, corroboration, new today, contributing machines, this node's
     *  standing with the graph and whether it shares. */
    community(): Promise<m.CommunityStats>;
    /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
    rule(identifier: string): Promise<m.ThreatRule>;
}
/** The protection settings, the owner's (sharing consent is not one of them). */
export declare class Settings extends Namespace {
    get(): Promise<m.Settings>;
    /** Change the named settings; a field left out stays as it is. Lowering protection resolves to a held change.
     * `notifications`: only the policy fields it names change. `conversationText`: who may read the conversation text
     * Blackbox keeps ("off", "this-dashboard" or "on"). `categories`: the detection categories to change, each by its key.
     * `protectedPaths`: the WHOLE list of protected file paths (it replaces the saved one). `historyDays`: how long the
     * agent history is kept (1-365). The rest as the Python client's `settings.set`. */
    set(options: SettingsOptions): Promise<Change<m.Settings>>;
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
export declare class Approvals extends Namespace {
    /** The changes waiting for the person's yes. */
    list(): Promise<Page<m.Approval>>;
    get(id: string): Promise<m.Approval>;
    /** `blackbox approve`'s first step: a one-time challenge root proves from the person's own terminal. */
    challenge(id: string): Promise<m.ApprovalChallenge>;
    /** Its second step: approved only when root wrote the challenge (refused: `ApprovalDenied`). */
    confirm(id: string): Promise<m.Approval>;
    /**
     * A companion app's answer: `proof` is the hex HMAC-SHA256, with its paired key, of
     * `<approve|deny>:<id>:<route>:<bodySha256>` (the held change's own fields). Answered only from the companion app
     * the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
     */
    answer(id: string, answer: {
        approve: boolean;
        proof: string;
    }): Promise<m.Approval>;
    /** Whether a companion app's key is paired, and where the person can confirm a held change. */
    pairing(): Promise<m.Pairing>;
    /**
     * Pair a companion app's `key` (64 hex characters). With `proof`, the hex HMAC-SHA256 of `pair:<key>` made with the
     * key in force, it pairs at once; a first or fresh key is held for the person (`Change.approval`). Paired only from
     * the companion app the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
     */
    pair(key: string, options?: {
        proof?: string;
    }): Promise<Change<m.Pairing>>;
}
/** The notifications a companion app shows instead of the plugin's own notifier: the feed, the delivery lease, the
 * delivered cursor and the notifier. Every call is the owner's; the policy (mutes, quiet hours, details) is read and
 * changed with `settings`. Hold the lease while showing (`lease(name, 30)`, renewed; `lease(name, 0)` when done), read
 * `feed({ wait: 25 })` and `markDelivered(feed.top)` once shown (the cursor never moves back). */
export declare class Notifications extends Namespace {
    /** The notices after `since` (default: after the delivered cursor, what nobody has shown yet), oldest first, at most
     * `limit`; with `wait` seconds (at most 25), the engine answers once one arrives or the time is up. */
    feed(options?: {
        since?: number;
        limit?: number;
        wait?: number;
    }): Promise<m.NotificationFeed>;
    /** `holder` (this app's name) shows the notifications for `seconds` (at most 120; 0 gives the lease up): the plugin's
     * own notifier is silent meanwhile. A later claim by another app takes the lease over. The first claim waits for the
     * person (`Change.approval`) unless this is the companion app they paired; once they confirmed it, this process renews
     * at once. While it waits, Blackbox goes on showing the notifications. */
    lease(holder: string, seconds: number): Promise<Change<m.NotificationLease>>;
    /** The feed is shown up to `seq`; the cursor moves forward only, never past the feed's top. From a program that may not
     * show the notifications, passing one nobody has shown waits for the person. */
    markDelivered(seq: number): Promise<Change<m.DeliveredCursor>>;
    notifier(): Promise<m.NotifierState>;
    /** Hand one harmless notification to the system now; `sent` only when the system took it. */
    test(): Promise<m.NotificationTest>;
    /** The person asked to be notified (call it from their click): the system asks them once. */
    allow(): Promise<m.NotifierState>;
}
/** The activity trail, the owner's: each hook event's time, agent, tool and call id, the hook's decision and its
 * findings' titles — never a prompt, a tool's input or output, or a command. */
export declare class Activity extends Namespace {
    /** One page, newest first; `total` is how many entries there are in all. */
    list(options?: {
        limit?: number;
        cursor?: string | null;
    }): Promise<Page<m.ActivityEntry>>;
}
/** The overview, the owner's: the agent actions checked in the last 24 hours, Network Shield's enforcer, the health
 * items `blackbox status` prints and the threat ruleset's age (seconds; null when it was never synced). */
export declare class Overview extends Namespace {
    get(): Promise<m.Overview>;
}
/** The person's Stop: whether Blackbox is stopped, and stopping it (that waits for the person) or starting it. */
export declare class Protection extends Namespace {
    get(): Promise<m.ProtectionState>;
    set(options: {
        stopped: boolean;
    }): Promise<Change<m.ProtectionState>>;
}
/** How often `jobs.wait` asks at most, after its first quick asks (milliseconds). */
export declare const MAX_JOB_POLL_MS = 5000;
/** How `jobs.watch` and `jobs.wait` follow a job: the time it may take, the first pause (doubled each time up to
 * `maxPollMs`: a backoff), and, for `wait`, a callback with each new state. */
export interface JobWait {
    timeoutMs?: number;
    pollMs?: number;
    maxPollMs?: number;
    onProgress?: (job: m.Job) => void;
}
/** Long calls running in the engine: read one, or follow it to its end with its progress. */
export declare class Jobs extends Namespace {
    get(id: string): Promise<m.Job>;
    /** Each new state of the job (its state, `progress` or `message` changed) until it ends or the time passes. */
    watch(id: string, options?: JobWait): AsyncGenerator<m.Job>;
    /** Follow the job and resolve to it done; `onProgress` gets each new state. A failed job throws its typed error
     * (its `error_code`). When the time passes first, it resolves to the job still `running`. A job the engine no longer
     * knows (it restarted) is `NotFound`. */
    wait(id: string, options?: JobWait): Promise<m.Job>;
}
