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
import { Agent, type AgentOptions } from "./agent.ts";
import { Events } from "./events.ts";
import type * as m from "./generated/models.ts";
import * as agentNs from "./agent_namespaces.ts";
import * as ns from "./namespaces.ts";
import * as shieldNs from "./shield_namespaces.ts";
import { type Answer } from "./transport.ts";
export declare const API = "v1";
/** The oldest engine this client works with: the engine its own install runs (the release raises both). */
export declare const MIN_ENGINE_VERSION = "1.10.0";
/** A fresh key for one change (a random UUID's 32 hex digits). */
export declare function newIdempotencyKey(): string;
/** The longest computed pause between two read attempts; the engine's own Retry-After is not capped. */
export declare const MAX_BACKOFF_MS = 4000;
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
/** A client with no secret: what code an agent runs may use. Only the self-scoped namespaces. */
export declare class AgentClient implements ns.Requester {
    #private;
    readonly findings: ns.AgentFindings;
    readonly events: Events;
    readonly permissions: ns.AgentPermissions;
    readonly threats: ns.Threats;
    /** Its own sessions (an agent's client: `agents.sessions`); the person's client narrows it to every agent and every
     * session (`Agents`). */
    readonly agents: agentNs.OwnAgents;
    /** @internal Build it with `connect()`. */
    constructor(link: unknown);
    protected makeFindings(): ns.AgentFindings;
    protected makeAgents(): agentNs.OwnAgents;
    protected makePermissions(): ns.AgentPermissions;
    protected makeThreats(): ns.Threats;
    get home(): string | null;
    /** Why this client is not an owner although it was not asked to be an agent ("" when nothing stops it). */
    get ownerUnavailable(): string;
    get options(): Readonly<Required<ClientOptions>>;
    /** True once the engine answered and proved itself (and until a call finds it gone). */
    get running(): boolean;
    /** "" while connected, else why not (`NOT_CONNECTED_WHY`): read it instead of asking the engine again. */
    get whyNotRunning(): string;
    /** The proven engine's address ("" before it answered): the help link of an error raised on its verdict. */
    get engineUrl(): string;
    /** "owner" while this client holds the owner key (or, not connected yet, one waits for it), else "agent". */
    get scope(): "owner" | "agent";
    toString(): string;
    toJSON(): string;
    /** The engine's coarse health; `state: "off"` when no engine answers (nothing listens, not in time, or the
     * connection ended without an answer) and `"starting"` inside its start window (never throws for either). */
    health(): Promise<m.Health>;
    /** Protect your own agent or bot: `agent.check` and `agent.guard` (see `Agent`). */
    agent(name: string, options?: AgentOptions): Agent;
    /** Connect before a check when not connected; the unchecked verdict when that fails, else null. WHY connect first:
     * nothing listening or still starting is "not there" (`onUnavailable`); reached and quiet is a block. */
    private connectForCheck;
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
    check(tool: string, args?: Record<string, unknown>, options?: CheckOptions): Promise<m.Verdict>;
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
    withIdempotencyKey<R>(run: (key: string) => Promise<R>, key?: string): Promise<R>;
    request(method: string, path: string, options?: {
        query?: Record<string, string>;
        body?: unknown;
        timeoutMs?: number;
    }): Promise<Answer>;
    /** Refuse here what this client may not send (nothing: the engine answers an agent client for itself). */
    protected admit(_method: string, _path: string): void;
    private sendOnce;
}
/** The person's own program: every namespace. Build it with `connect()`. Without an owner key it may use (a sandbox
 * refused the key file, Windows, a key others can read, none) its `scope` is "agent": an agent's calls still go, and an
 * owner call throws `NotAuthorized` saying why (`ownerUnavailable`). */
export declare class Client extends AgentClient {
    readonly settings: ns.Settings;
    readonly approvals: ns.Approvals;
    readonly findings: ns.Findings;
    readonly agents: agentNs.Agents;
    readonly shields: shieldNs.Shields;
    readonly jobs: ns.Jobs;
    readonly protection: ns.Protection;
    readonly notifications: ns.Notifications;
    readonly activity: ns.Activity;
    readonly overview: ns.Overview;
    readonly permissions: ns.Permissions;
    readonly threats: ns.OwnerThreats;
    /** @internal Build it with `connect()`. */
    constructor(link: unknown);
    protected makeFindings(): ns.Findings;
    protected makeAgents(): agentNs.Agents;
    protected admit(method: string, path: string): void;
    protected makePermissions(): ns.Permissions;
    protected makeThreats(): ns.OwnerThreats;
}
/**
 * Connect to the local engine: a `Client` (`scope` "owner" when this program holds the owner key), or with `asAgent` an
 * `AgentClient` that never reads it.
 * Never throws because no engine answers, or because it is still starting: the client's `running` is false, `health()` says
 * "off", `check()` follows `onUnavailable`, and any other call connects then or throws `EngineNotRunning`.
 * An engine that answers but can not prove itself, or is too old, IS an error here.
 */
export declare function connect(options: ConnectOptions & {
    asAgent: true;
}): Promise<AgentClient>;
export declare function connect(options?: ConnectOptions & {
    asAgent?: false;
}): Promise<Client>;
export declare function connect(options?: ConnectOptions): Promise<Client | AgentClient>;
