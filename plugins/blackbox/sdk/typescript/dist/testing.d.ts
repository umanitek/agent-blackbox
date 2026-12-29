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
import { type AgentClient, type Client, type ConnectOptions } from "./client.ts";
import * as m from "./generated/models.ts";
/** The operations it has a behaviour of its own for; every other one it serves answers its scripted answer or example. */
export declare const OWN: readonly ["health.get", "check.run", "events.read", "findings.recent", "findings.get", "approvals.waiting", "approvals.get", "settings.get", "settings.update", "threats.status", "threats.lookup", "permissions.request", "permissions.requests", "shields.list", "agents.list", "agents.instances", "agents.instance", "agents.coverage", "agents.instance_actions", "agents.profiles", "agents.process", "jobs.get"];
/** The public operations it does not serve, each with why (they answer 501): the Python fake's, word for word. */
export declare const NOT_SERVED: Readonly<Record<string, string>>;
/** Every public operation it serves: all but those NOT_SERVED. */
export declare const SERVED: readonly string[];
/** What `troubleOnCheck` can make a check answer (the client must block on each, security review S3). */
export declare const TROUBLES: readonly ["late", "error", "not-a-verdict", "unknown-decision", "dropped", "cut", "malformed", "garbage", "half-formed"];
export declare class FakeEngine {
    #private;
    readonly home: string;
    private readonly server;
    readonly port: number;
    readonly engineVersion: string;
    readonly instanceId: string;
    key: string;
    callersAreUnidentified: boolean;
    holdChanges: boolean;
    /** Answer every held change at once ("approved" or "denied"), as if the person did. */
    answerHeld: "approved" | "denied" | null;
    /** Answer every ask a check raises at once ("allowed" or "denied"); null leaves it waiting. */
    answerAsks: "allowed" | "denied" | null;
    troubleOnCheck: (typeof TROUBLES)[number] | null;
    readonly calls: [string, string][];
    readonly checked: Record<string, unknown>[];
    /** (operation, body) of each change answered by default, in order. */
    readonly changes: [string, Record<string, unknown>][];
    /** Every request's `blackbox-client` header ("" none), in order. */
    readonly clients: string[];
    /** Every credential a request carried, in order. */
    readonly tokensSeen: string[];
    /** What an impostor on the port was sent (`swapInImpostor`). */
    readonly impostorTokens: string[];
    shields: m.ShieldStatus[];
    agents: m.Agent[];
    instances: m.AgentInstance[];
    coverage: m.AgentCoverage[];
    actions: Record<string, m.AgentAction[]>;
    profiles: m.AgentProfile[];
    /** The event log, newest last; at most `maxEvents` kept (older ones are gone: a gap). */
    maxEvents: number;
    private constructor();
    /** Start a fake engine with a fresh home of its own. */
    static start(options?: {
        engineVersion?: string;
    }): Promise<FakeEngine>;
    /** A client connected to this fake (owner unless `asAgent`), typed as `connect()` is. */
    connect(options: ConnectOptions & {
        asAgent: true;
    }): Promise<AgentClient>;
    connect(options?: ConnectOptions & {
        asAgent?: false;
    }): Promise<Client>;
    connect(options?: ConnectOptions): Promise<Client | AgentClient>;
    scriptCheck(verdict: m.Verdict): void;
    addFinding(finding: m.Finding): void;
    /** Append one event to the log (the oldest beyond `maxEvents` are dropped) and wake long-polls; `outcome`: how a
     * closing one (`ask.answered`, `approval.done`) closed. */
    emit(kind: string, ref?: string, summary?: string, outcome?: string): m.Event;
    /** The log is lost (as after a reinstall): a new epoch, nothing kept. Cursors from before get a gap. */
    resetEvents(): void;
    private wake;
    /** `jobs.get` of `id` answers `states` one per read, then the last one again: for testing a wait. */
    scriptJob(id: string, states: m.Job[]): void;
    /** The next `times` calls of `operation` answer `status` (a 5xx or a 429 is marked retryable), with a `Retry-After`
     * of `retryAfter` seconds when given. `code` is the error code the answer carries (default: the status's); for
     * example `failNext("health.get", 1, 503, null, "engine_starting")` answers as an engine still starting does. */
    failNext(operation: string, times?: number, status?: number, retryAfter?: number | null, code?: string | null): void;
    /** What `operation` answers from now on (a record; for a list operation, an array of them), in place of its example.
     * Only for an operation without a behaviour of its own (`OWN` has its own scripts). */
    answer(operation: string, record: unknown): void;
    /** `operation`'s example answer (the spec's), what it answers until the test scripts another. */
    example(operation: string): unknown;
    /** The person said yes: the same change, sent again, applies (as the engine's approvals do). */
    approve(id: string): void;
    deny(id: string): void;
    /** Stop answering, as an engine that went away (its port closes); the home stays until `close()`. */
    stop(): Promise<void>;
    /** Stop, and let another program take the port: it answers like an engine (a proof it can not sign, empty
     * lists) and keeps every credential it is sent. Tests that a client never sends its credential to a listener
     * that did not prove itself on that connection (J13). */
    swapInImpostor(): Promise<void>;
    close(): Promise<void>;
    private close_;
    private scope;
    private admit;
    private holdUnlessApproved;
    private page;
    private check;
    /** What each served operation answers (a table, so adding one is one line). */
    private readonly handlers;
    /** The events after `cursor`: a gap first when its epoch is gone or its place was trimmed; waits up to
     * `wait` seconds (at most 25) for the next when there is none. */
    private eventsAfter;
    private pageAfter;
    private health;
    /** An operation without a behaviour of its own: held when asked, recorded, answered (scripted, else its example). */
    private byDefault;
    private findingsPage;
    private updateSettings;
    private newAsk;
    private dispatch;
    private reply;
    /** A failed request's status and answer: a held change (428) or the error envelope (a Retry-After into `extra`). */
    private failure;
    /** The first answer kept for this key, when it named this same change; another change under it is refused. */
    private replayFor;
    /** As the engine's router: a final answer is kept for its key; a held (428), rate-limited or failed one is not. */
    private keep;
}
