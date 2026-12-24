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
declare class Namespace {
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
export declare class Findings extends Namespace {
    recent(options?: {
        limit?: number;
        cursor?: string | null;
    }): Promise<Page<m.Finding>>;
    get(id: string): Promise<m.Finding>;
    /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
     * program (else `ScopeRefused`). Owner only; every read is audited first. */
    occurrence(occurrence: string, options?: {
        conversation?: boolean;
    }): Promise<m.FindingConversation>;
    /** This machine's agent sessions for the Local graph tab, newest first, each with its events and threats; no
     * conversation text (read it by a threat's `occurrence` with `occurrence`). Owner only. */
    localGraph(options?: {
        sessions?: number;
    }): Promise<m.LocalGraph>;
    /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
    watchSuggestion(occurrence: string): Promise<m.WatchSuggestion>;
}
export declare class AgentPermissions extends Namespace {
    list(agent?: string): Promise<Page<m.Permission>>;
    requests(): Promise<Page<m.Ask>>;
    /** Ask the person for a permission this agent does not have. */
    request(capability: string, options?: {
        what?: string;
        reason?: string;
    }): Promise<m.Ask>;
}
export declare class Permissions extends AgentPermissions {
    /** Tightening applies at once; loosening resolves to a held change. */
    set(capability: string, mode: "allow" | "ask" | "block", options?: {
        agents?: string[];
        project?: string | null;
        ports?: number[];
    }): Promise<Change<Page<m.Permission>>>;
    /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
     * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
    answer(askId: string, answer: "once" | "agent" | "all" | "always" | "deny", project?: boolean): Promise<Change<m.Ask>>;
    /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
    heldBack(): Promise<Page<m.AskHeldBack>>;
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
    acceptOpenPlace(place: string | {
        path?: string;
        row?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
    clearOpenPlace(place: {
        path?: string;
        row?: string;
    }): Promise<Change<m.PermissionCatalogue>>;
    /** Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms). */
    stopForRestart(instance: string): Promise<Change<m.PermissionCatalogue>>;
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
    /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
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
    rule(identifier: string): Promise<m.ThreatRule>;
}
export declare class Settings extends Namespace {
    get(): Promise<m.Settings>;
    /** Lowering protection resolves to a held change (sharing consent is not a setting). */
    update(change: m.SettingsChange): Promise<Change<m.Settings>>;
    /** Delete every kept prompt text now; it can not be undone (the entries, findings and audit trail stay). The
     * answer says only how many entries lost their text: read the state after with `agents.prompt_text`. */
    deletePromptText(): Promise<m.PromptTextDeleted>;
    /** The person's agent history to keep, a page at a time (oldest first, with its total); never a prompt's text. */
    exportHistory(options?: {
        limit?: number;
        cursor?: string | null;
    }): Promise<Page<m.ExportedInstance>>;
}
export declare class Approvals extends Namespace {
    waiting(): Promise<Page<m.Approval>>;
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
/** The agent sessions a caller may read: code an agent runs gets only its own session and the sub-agents it started
 * (the engine scopes every answer); the person's programs get every one, through `Agents`. */
export declare class OwnAgents extends Namespace {
    /** The agent sessions running now (state "live") or ended ("ended", newest first); an agent sees only its own. */
    instances(options?: {
        state?: "live" | "ended";
        limit?: number;
        cursor?: string | null;
        wait?: number;
        agent?: string;
        project?: string;
        since?: number;
        until?: number;
        outcome?: "refused" | "too-late" | "stopped";
        kind?: "session" | "sub-agent" | "all";
    }): Promise<Page<m.AgentInstance>>;
    instance(id: string): Promise<m.AgentInstance>;
    /** An instance's timeline, oldest first, a page at a time; never a prompt's text. */
    actions(id: string, options?: {
        limit?: number;
        cursor?: string | null;
    }): Promise<Page<m.AgentAction>>;
}
export declare class Agents extends OwnAgents {
    list(): Promise<Page<m.Agent>>;
    /** What one profile (an agent and its config home, as `profiles()` lists it) runs under, from the real files. */
    profile(agent: string, home: string, project?: string): Promise<m.AgentProfileDetail>;
    /** The agents and project folders a history view of one kind (session or sub-agent) offers to narrow by. */
    historyFacets(kind?: "session" | "sub-agent"): Promise<m.AgentHistoryFacets>;
    /** Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running. */
    profiles(): Promise<Page<m.AgentProfile>>;
    /** One process: whose agent session it is, its program, its code signer and its sandbox. */
    process(pid: number): Promise<m.AgentProcess>;
    /** Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session. */
    coverage(): Promise<Page<m.AgentCoverage>>;
    /** Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why. */
    /** Install a coding agent's hooks (`agent` as `coverage()` names it), or remove them: removing waits for the person. */
    setHooks(agent: string, on?: boolean): Promise<Change<m.AgentHooksChanged>>;
    /** What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and the
     * newer-than-tested notice. */
    map(): Promise<m.AgentMap>;
    unprotected(): Promise<Page<m.AgentUnprotectedRun>>;
    protect(id: string, on?: boolean): Promise<Change<m.Agent>>;
    /** Re-trust a developer's own agent (`custom:<name>`): the next use from your own program binds it again; waits for the person. */
    /** Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold
     * some; never a prompt's text (the switch itself is in the settings). */
    promptText(): Promise<m.PromptTextState>;
    forget(id: string): Promise<Change<m.Agent>>;
    /** The Connected agents strip: one card per protected agent, whether it is active and its findings. */
    connected(): Promise<Page<m.ConnectedAgent>>;
    /** Whether new agents are protected automatically, the agents not protected, and the recent automatic ones. */
    attachCoverage(): Promise<m.AgentAttachCoverage>;
    /** Protect every agent, now and later (never one the person switched off): how many, and every error. A half that
     * failed is still an answer, not a thrown error: read `errors`. */
    protectAll(): Promise<m.AgentProtectAll>;
    rescan(): Promise<m.Job>;
    /** A prompt the person chose to keep, as one timeline entry (`AgentAction.entry_id`), while the person's switch
     * allows this program (else `ScopeRefused`) and recording is on (else `NotFound`). */
    keptPrompt(id: string, entry: string): Promise<m.KeptPrompt>;
    /** Several kept prompts of one instance in one read (up to 500 `AgentAction.entry_id` values): each that holds kept
     * text, in the order asked, under `keptPrompt`'s rules. */
    keptPrompts(id: string, entries: string[]): Promise<Page<m.KeptPrompt>>;
}
/** Network Shield: the machine, its internet traffic, SSH access and the freeze, the public lists, remote access.
 * Every call is the owner's. What turns protection down (approving a key, lowering SSH access, lifting a freeze,
 * accepting a list's new size, unlocking remote access, switching the automatic block off, unblocking an address)
 * waits for the person (`Change.wait`). `freezeMachine` freezes at the trusted level only, which the person can lift
 * themselves (a full freeze, which only the organisation can lift, is never a client's). */
export declare class NetworkShield extends Namespace {
    system(): Promise<m.SystemStatus>;
    traffic(): Promise<m.NetworkTraffic>;
    ssh(): Promise<m.SshAccessStatus>;
    freeze(): Promise<m.FreezeStatus>;
    lists(): Promise<Page<m.PublicList>>;
    remote(): Promise<m.RemoteAccess>;
    /** What is exposed on this machine: what listens for connections, what starts by itself, the tamper look. */
    exposure(): Promise<m.ExposureView>;
    /** How well this machine is set up: the score, each check and the fixes wanted and applied. */
    posture(): Promise<m.PostureView>;
    /** Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person). */
    postureFix(fix: string, apply?: boolean): Promise<Change<m.PostureFixes>>;
    /** Ask the system protection helper for a fresh posture look (at once). */
    postureRefresh(): Promise<Change<m.PostureRefreshRequested>>;
    /** Switch the tamper guard on (at once) or off (while it is on, that waits for the person). */
    tamperGuard(on: boolean): Promise<Change<m.TamperGuardState>>;
    /** The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names and
     * the shield's alerts. */
    overview(): Promise<m.NetworkOverview>;
    /** What this machine knows of `ip`: the name DNS Shield saw it looked up as, and when; country and network are
     * "unknown" (Blackbox never asks an outside service). */
    address(ip: string): Promise<m.AddressInfo>;
    /** The latest names the helper refused, newest first (at most `limit`, 300 at most). */
    blocks(limit?: number): Promise<Page<m.BlockedName>>;
    /** Set SSH access's level (lowering it waits for the person) and/or remove stored approvals not in force. */
    sshSettings(options: {
        level?: string;
        removeUnreadable?: string[];
    }): Promise<Change<m.SshAccessStatus>>;
    /** Let the key with this SHA256 fingerprint log in as `users` (that waits for the person). */
    /** Let the key with this SHA256 fingerprint log in as `users`, under `label` ("" names it by the key's comment);
     * that waits for the person. */
    approveKey(fingerprint: string, users?: string[], label?: string): Promise<Change<m.SshAccessStatus>>;
    unapproveKey(fingerprint: string): Promise<Change<m.SshAccessStatus>>;
    /** Remove a key from `user`'s authorized-keys file (the system protection helper does it). */
    removeKey(user: string, fingerprint: string): Promise<Change<m.SshKeyRemovalRequested>>;
    /** Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
     * `reason` is shown with the freeze; `autoReleaseSeconds` lifts it by itself after that long (0 never). */
    freezeMachine(options?: {
        reason?: string;
        autoReleaseSeconds?: number;
    }): Promise<Change<m.FreezeStatus>>;
    /** Lift the freeze: with the organisation's release code, or the person's own yes (that waits for them). */
    unfreeze(releaseCode?: string): Promise<Change<m.FreezeStatus>>;
    /** Lift the freeze with the organisation's signed release: its ed25519 signature and the command, expiry and machine
     * it is bound to (that waits for the person). */
    unfreezeSigned(signatureHex: string, options?: {
        commandId?: string;
        expiresAt?: number;
        machineId?: string;
    }): Promise<Change<m.FreezeStatus>>;
    /** Accept a public list's new size (that waits for the person); the change's value is every list. */
    acceptListSize(list: string): Promise<Change<Page<m.PublicList>>>;
    /** Lock or unlock remote access, switch the automatic block on or off, and/or set its rules (`failures` failed logins
     * within `windowMinutes` block an address for `blockMinutes`); unlocking, off and a looser rule wait for the person. */
    remoteSettings(options: {
        lock?: boolean;
        autoBlock?: boolean;
        failures?: number;
        windowMinutes?: number;
        blockMinutes?: number;
    }): Promise<Change<m.RemoteLock>>;
    /** End a live remote session (its `RemoteSession.id`): at once, the system protection helper ends it. */
    endSession(sessionId: string): Promise<Change<m.SessionEndRequested>>;
    /** Refuse `ip` inbound for `minutes` (5 to 10080): at once, it only protects more. */
    blockAddress(ip: string, minutes?: number): Promise<Change<m.RemoteLock>>;
    /** Unblock an address the automatic block blocked (that waits for the person). */
    unblock(ip: string): Promise<Change<m.RemoteLock>>;
}
/** File Shield: the files and folders protected from agents, its refusals and real-time changes, and the OS sandbox.
 * Every call is the owner's. Protecting is at once; stopping protection waits for the person (`Change.wait`). */
export declare class FileShield extends Namespace {
    protected(): Promise<Page<m.ProtectedItem>>;
    /** Protect one more file or folder (from `~/` or `/`); the change's value is the protected list. */
    protect(path: string): Promise<Change<Page<m.ProtectedItem>>>;
    /** Stop protecting a file or folder: it turns protection down, so it waits for the person. */
    unprotect(path: string): Promise<Change<Page<m.ProtectedItem>>>;
    refusals(limit?: number): Promise<Page<m.FileRefusal>>;
    /** The real-time changes after `cursor`; read on from the page's `next_cursor` (also when it is empty). */
    changes(cursor?: string): Promise<Page<m.FileChange>>;
    sandbox(): Promise<m.SandboxStatus>;
    /** Relaunch GUI editor `app` (`cursor` | `windsurf`) inside the sandbox. */
    openInSandbox(app: string): Promise<Change<m.SandboxOpened>>;
}
export declare class Shields extends Namespace {
    readonly network: NetworkShield;
    readonly files: FileShield;
    constructor(c: Requester);
    list(): Promise<Page<m.ShieldStatus>>;
    get(id: string): Promise<m.ShieldStatus>;
    /** The shield's local events report, newest first (never the person's request in a list). */
    events(id: string): Promise<Page<m.ShieldEvent>>;
    /** One event whole (the person's request and its story, which never quotes it) by its `event_id`, while the person's
     * conversation-text switch allows this program (else `ScopeRefused`). */
    event(id: string, eventId: string): Promise<m.ShieldEvent>;
    /** What installed add-ons serve on this shield: each addition's method, query names and data's JSON Schema. */
    additions(id: string): Promise<Page<m.ShieldAdditionInfo>>;
    /** Read addition `name` (it only reads); `params` are its own query names (the listing's). Its `data` is the add-on's
     * record as JSON: decode it with your own type or the listing's schema. */
    addition(id: string, name: string, params?: Record<string, string>): Promise<m.ShieldAddition>;
    /** Send `body` (the add-on's own) to addition `name`; one that may turn protection down waits for the person. */
    changeAddition(id: string, name: string, body: Record<string, unknown>): Promise<Change<m.ShieldAddition>>;
    /** The shield's settings form (its fields, the engage switch first) and its saved values. */
    settings(id: string): Promise<m.ShieldSettingsForm>;
    /** Switch the shield on or off and/or replace some fields' values (by key), or remove stored entries not in force
     * (by key, their text). What is not named is kept; turning protection down waits for the person. */
    updateSettings(id: string, options: {
        enabled?: boolean;
        values?: Record<string, string[]>;
        removeUnreadable?: Record<string, string[]>;
    }): Promise<Change<m.ShieldSettingsForm>>;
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
    recent(options?: {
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
    set(stopped: boolean): Promise<Change<m.ProtectionState>>;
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
export {};
