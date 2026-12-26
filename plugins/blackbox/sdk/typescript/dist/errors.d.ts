/**
 * Every error the client throws: one hierarchy, one stable `code` each, with `docUrl` and `requestId`
 * (engine SDK design §5.3; the same codes as the Python client's `errors`).
 *
 *   try { await bb.findings.list() }
 *   catch (error) { if (error instanceof EngineUnavailable) ...; else if (error instanceof BlackboxError) error.code }
 *
 * A held change (428) is not an error: the client returns it as a `Change`. `EngineTimeout` is apart
 * from `EngineNotRunning`: a fail-open caller lets a call through when the engine is not there, but
 * refuses one it asked about and got no answer to in time.
 */
export declare const DOC_PATH = "/docs/errors/";
/** The engine's address when a client throws before it knows one (its default port, `DEFAULT_PORT`). */
export declare const DEFAULT_ENGINE_URL = "http://127.0.0.1:9700";
/** The help page of `code` on the engine at `baseUrl` (the default engine when it is not known). */
export declare function helpUrl(code: string, baseUrl?: string): string;
export interface ErrorFacts {
    code?: string;
    docUrl?: string;
    /** The engine the error is about, for its help link when `docUrl` is not given. */
    baseUrl?: string;
    requestId?: string;
    retryable?: boolean;
    details?: Record<string, string>;
    status?: number;
    /** The request field the engine refused ("scope.folder", "rules[2]"; "" when no one field is). */
    param?: string;
    /** The seconds the engine asked the caller to wait before asking again (its `Retry-After`). */
    retryAfter?: number | null;
    /** The engine's answer carried the v1 error envelope (`{"error": {code, …}}`). */
    enveloped?: boolean;
}
export declare class BlackboxError extends Error {
    static defaultCode: string;
    readonly code: string;
    readonly docUrl: string;
    readonly requestId: string;
    readonly retryable: boolean;
    readonly details: Record<string, string>;
    readonly status: number;
    readonly param: string;
    /** The seconds the engine asked the caller to wait before asking again (its `Retry-After`; null: it named no
     * wait). A read the client retries waits exactly this long, when it fits the client's retry budget. */
    readonly retryAfter: number | null;
    /** True when the engine's answer carried the v1 error envelope; false for a bare answer (an engine older than v1: the
     * released 1.9 gate refuses every /api/v1 path with a bare 403) and for an error no engine answered. A caller that
     * falls back for an older engine keys on this, never on the status alone: a current engine's refusal is enveloped. */
    readonly enveloped: boolean;
    /** The Idempotency-Key of the change this error is about ("" for any other call): send the SAME change again
     * inside `bb.withIdempotencyKey(..., this)` and it is applied once, whether or not the first reached the engine. */
    idempotencyKey: string;
    constructor(message: string, facts?: ErrorFacts);
}
export declare class EngineUnavailable extends BlackboxError {
    static defaultCode: string;
}
/** The engine is running but starting (its settings not read, or its port not taken, yet): retryable, after its
 * `retryAfter`. Show "starting", never "down". */
export declare class EngineStarting extends EngineUnavailable {
    static defaultCode: string;
}
export declare class EngineNotRunning extends EngineUnavailable {
    static defaultCode: string;
}
/** Another program answers on the engine's port, and nothing it says is an engine's (a web page, another service): the
 * engine is not there. A program that answers like one and can not prove it is `EngineIdentityUnproven`. */
export declare class OtherProgram extends EngineNotRunning {
}
export declare class EngineTimeout extends EngineUnavailable {
    static defaultCode: string;
}
/** The engine took the connection, then it ended without a whole answer: a `check()` blocks on it. */
export declare class EngineConnectionLost extends EngineUnavailable {
    static defaultCode: string;
}
/** Why a client `connect()` gave is not connected, by the error it caught (`whyNotRunning`): the errors that leave a
 * client anyway (the narrower class first: the first match is the reason). An engine that can not prove itself or is too old is an error of `connect()` instead. */
export declare const NOT_CONNECTED_WHY: ReadonlyArray<readonly [new (...args: never[]) => BlackboxError, string]>;
export declare class EngineIdentityUnproven extends EngineUnavailable {
    static defaultCode: string;
}
export declare class EngineTooOld extends EngineUnavailable {
    static defaultCode: string;
}
export declare class NotAuthorized extends BlackboxError {
    static defaultCode: string;
}
export declare class ScopeRefused extends BlackboxError {
    static defaultCode: string;
}
export declare class ApprovalDenied extends BlackboxError {
    static defaultCode: string;
}
export declare class ApprovalExpired extends BlackboxError {
    static defaultCode: string;
}
export declare class NotFound extends BlackboxError {
    static defaultCode: string;
}
export declare class InvalidRequest extends BlackboxError {
    static defaultCode: string;
}
/** An `Idempotency-Key` already sent with another change: a key names one change (a new change, a new key). */
export declare class IdempotencyKeyReused extends InvalidRequest {
    static defaultCode: string;
}
export declare class TooLarge extends BlackboxError {
    static defaultCode: string;
}
export declare class RateLimited extends BlackboxError {
    static defaultCode: string;
}
export declare class EngineError extends BlackboxError {
    static defaultCode: string;
}
/** A guarded call was refused before it ran (`agent.guard`); `verdict` says why. Thrown by the client. */
export declare class Blocked extends BlackboxError {
    readonly verdict: unknown;
    static defaultCode: string;
    constructor(message: string, verdict: unknown, facts?: ErrorFacts);
}
type ErrorClass = new (message: string, facts?: ErrorFacts) => BlackboxError;
/** The class each code the engine sends maps to; unknown codes fall back to the HTTP status. */
export declare const BY_CODE: Readonly<Record<string, ErrorClass>>;
/** The code an answer of each status means when it carries no envelope (the real engine's: a bare 503 is
 * `engine_unavailable`). The test engine answers its injected failures with the same codes. */
export declare const BY_STATUS: Readonly<Record<number, string>>;
/** The typed error for an error answer with HTTP `status` and decoded JSON `body` (anything). */
export declare function fromAnswer(status: number, body: unknown, baseUrl: string, requestId?: string, retryAfter?: number | null): BlackboxError;
export {};
