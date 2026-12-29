/**
 * The one way the client sends a request: HTTP to 127.0.0.1, one connection per request, proven first — the
 * same as the Python client's `transport`.
 *
 *   const wire = new Transport("127.0.0.1", 9700, 5000);
 *   await wire.send("GET", "/api/v1/health");                                           // no credential
 *   await wire.send("GET", "/api/v1/findings", { owner: { key, port, instanceId } });    // proven, then the bearer
 *
 * For an OWNER request the connection is proven before the credential goes on it (security review J13): on that very
 * socket the client asks `GET /api/v1/health?nonce=…`, checks the engine signed it for the recorded port and
 * instance, and only then sends the request carrying the bearer (`proof.bearer`, never the raw key). If the
 * second request does not run on the proven socket, nothing is sent: `EngineIdentityUnproven`.
 *
 * `send` throws `EngineNotRunning` when nothing listens (the connection is refused), `EngineTimeout` when the
 * engine was reached and did not answer in time, `EngineConnectionLost` when the connection ended without a
 * whole answer (a reset, a cut stream), and the typed error for an error status, except 428 (a
 * change held for the person), which is returned. Node's `http` reads no proxy settings; a redirect is never
 * followed; a host that is not 127.0.0.1 is a programming error.
 */
import { HELD, type Answer } from "./wire.ts";
export { HELD, type Answer };
export declare const LOOPBACK_HOSTS: ReadonlySet<string>;
export declare const MAX_ANSWER_BYTES: number;
export declare const TOKEN_HEADER = "x-blackbox-token";
/** What proves an owner connection: the owner key and the recorded port and instance it must be signed for. */
export interface OwnerProof {
    key: string;
    port: number;
    instanceId: string;
}
export interface SendOptions {
    query?: Record<string, string>;
    body?: unknown;
    owner?: OwnerProof | null;
    timeoutMs?: number;
    /** Headers of this request alone (a change's idempotency-key). */
    headers?: Record<string, string>;
}
/** The longest wait a Retry-After is read as (a day): a larger or malformed value is no wait named. */
export declare const MAX_RETRY_AFTER = 86400;
/** A `Retry-After` header's wait in seconds, read strictly: whole seconds from 0 to a day, or an HTTP date (the
 * seconds from *now* to then: 0 once past, rounded up). Anything else (a negative, fractional or huge number, another
 * date form, text) names no wait. */
export declare function retryAfterOf(value: string | string[] | undefined, now?: number): number | null;
export declare class Transport {
    readonly host: string;
    readonly port: number;
    readonly timeoutMs: number;
    readonly baseUrl: string;
    constructor(host: string, port: number, timeoutMs?: number);
    send(method: string, path: string, options?: SendOptions): Promise<Answer>;
    /** Ask for a signed nonce on the agent's socket; resolve to that socket when the engine proved itself on it. */
    private prove;
    /** One request and its whole raw answer. With `mustUse`, the request is refused unless it goes on that socket. */
    private once;
    private engineError;
    private answer;
}
