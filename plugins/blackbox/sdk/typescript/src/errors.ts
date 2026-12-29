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

export const DOC_PATH = "/docs/errors/";
/** The engine's address when a client throws before it knows one (its default port, `DEFAULT_PORT`). */
export const DEFAULT_ENGINE_URL = "http://127.0.0.1:9700";

/** The help page of `code` on the engine at `baseUrl` (the default engine when it is not known). */
export function helpUrl(code: string, baseUrl = ""): string {
  return (baseUrl || DEFAULT_ENGINE_URL).replace(/\/+$/, "") + DOC_PATH + code;
}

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

export class BlackboxError extends Error {
  static defaultCode = "internal";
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
  idempotencyKey = "";

  constructor(message: string, facts: ErrorFacts = {}) {
    super(message);
    this.name = new.target.name;
    this.code = facts.code || (new.target as typeof BlackboxError).defaultCode;
    // WHY never empty: an error the client throws itself (no engine answered) still links its help page, on the
    // engine at `baseUrl` when the client knows it, else the default engine's address.
    this.docUrl = facts.docUrl || helpUrl(this.code, facts.baseUrl);
    this.requestId = facts.requestId ?? "";
    this.retryable = facts.retryable ?? false;
    this.details = facts.details ?? {};
    this.status = facts.status ?? 0;
    this.param = facts.param ?? "";
    this.retryAfter = facts.retryAfter ?? null;
    this.enveloped = facts.enveloped ?? false;
  }
}

export class EngineUnavailable extends BlackboxError { static override defaultCode = "engine_unavailable"; }
/** The engine is running but starting (its settings not read, or its port not taken, yet): retryable, after its
 * `retryAfter`. Show "starting", never "down". */
export class EngineStarting extends EngineUnavailable { static override defaultCode = "engine_starting"; }
export class EngineNotRunning extends EngineUnavailable { static override defaultCode = "engine_not_running"; }
/** Another program answers on the engine's port, and nothing it says is an engine's (a web page, another service): the
 * engine is not there. A program that answers like one and can not prove it is `EngineIdentityUnproven`. */
export class OtherProgram extends EngineNotRunning {}
export class EngineTimeout extends EngineUnavailable { static override defaultCode = "engine_timeout"; }
/** The engine took the connection, then it ended without a whole answer: a `check()` blocks on it. */
export class EngineConnectionLost extends EngineUnavailable { static override defaultCode = "engine_connection_lost"; }

/** Why a client `connect()` gave is not connected, by the error it caught (`whyNotRunning`): the errors that leave a
 * client anyway (the narrower class first: the first match is the reason). An engine that can not prove itself or is too old is an error of `connect()` instead. */
export const NOT_CONNECTED_WHY: ReadonlyArray<readonly [new (...args: never[]) => BlackboxError, string]> = [
  [EngineStarting, "starting"], [OtherProgram, "another program"], [EngineNotRunning, "not running"],
  [EngineTimeout, "timed out"], [EngineConnectionLost, "connection lost"]];
export class EngineIdentityUnproven extends EngineUnavailable { static override defaultCode = "engine_identity_unproven"; }
export class EngineTooOld extends EngineUnavailable { static override defaultCode = "engine_too_old"; }
export class NotAuthorized extends BlackboxError { static override defaultCode = "not_authorized"; }
export class ScopeRefused extends BlackboxError { static override defaultCode = "scope_refused"; }
export class ApprovalDenied extends BlackboxError { static override defaultCode = "approval_denied"; }
export class ApprovalExpired extends BlackboxError { static override defaultCode = "approval_expired"; }
export class NotFound extends BlackboxError { static override defaultCode = "not_found"; }
export class InvalidRequest extends BlackboxError { static override defaultCode = "invalid_request"; }
/** An `Idempotency-Key` already sent with another change: a key names one change (a new change, a new key). */
export class IdempotencyKeyReused extends InvalidRequest { static override defaultCode = "idempotency_key_reused"; }
export class TooLarge extends BlackboxError { static override defaultCode = "too_large"; }
export class RateLimited extends BlackboxError { static override defaultCode = "rate_limited"; }
export class EngineError extends BlackboxError { static override defaultCode = "internal"; }

/** A guarded call was refused before it ran (`agent.guard`); `verdict` says why. Thrown by the client. */
export class Blocked extends BlackboxError {
  static override defaultCode = "blocked";
  constructor(message: string, readonly verdict: unknown, facts: ErrorFacts = {}) { super(message, facts); }
}

type ErrorClass = new (message: string, facts?: ErrorFacts) => BlackboxError;

/** The class each code the engine sends maps to; unknown codes fall back to the HTTP status. */
export const BY_CODE: Readonly<Record<string, ErrorClass>> = {
  engine_unavailable: EngineUnavailable, engine_starting: EngineStarting, engine_identity_unproven: EngineIdentityUnproven,
  engine_too_old: EngineTooOld, not_authorized: NotAuthorized, scope_refused: ScopeRefused,
  agent_cannot_change: ScopeRefused, read_only_view: ScopeRefused, caller_unverified: ScopeRefused, conversation_text_off: ScopeRefused, agent_not_trusted: ScopeRefused, approval_denied: ApprovalDenied, approval_expired: ApprovalExpired,
  not_found: NotFound, invalid_request: InvalidRequest, query_limit: InvalidRequest, idempotency_key_reused: IdempotencyKeyReused, too_large: TooLarge,
  rate_limited: RateLimited, graph_unavailable: EngineError, addon_unavailable: EngineError, internal: EngineError,
};
/** The code an answer of each status means when it carries no envelope (the real engine's: a bare 503 is
 * `engine_unavailable`). The test engine answers its injected failures with the same codes. */
export const BY_STATUS: Readonly<Record<number, string>> = {
  400: "invalid_request", 401: "not_authorized", 403: "scope_refused", 404: "not_found", 413: "too_large",
  422: "invalid_request", 429: "rate_limited", 503: "engine_unavailable",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A text field of the envelope, or `fallback` when it is missing or empty. */
function text(envelope: Record<string, unknown> | null, name: string, fallback: string): string {
  const value = envelope?.[name];
  return typeof value === "string" && value ? value : fallback;
}

/** The typed error for an error answer with HTTP `status` and decoded JSON `body` (anything). */
export function fromAnswer(status: number, body: unknown, baseUrl: string, requestId = "", retryAfter: number | null = null): BlackboxError {
  const envelope = isRecord(body) && isRecord(body.error) ? body.error : null;
  const fallback = BY_STATUS[status] ?? "internal";
  const code = text(envelope, "code", fallback);
  const details = isRecord(envelope?.details)
    ? Object.fromEntries(Object.entries(envelope.details).map(([key, value]) => [key, String(value)])) : {};
  const Class = BY_CODE[code] ?? BY_CODE[fallback] ?? EngineError;
  return new Class(text(envelope, "message", `the engine answered ${status}`), {
    code, details, status, param: text(envelope, "param", ""), retryAfter, enveloped: envelope !== null,
    docUrl: text(envelope, "doc_url", baseUrl + DOC_PATH + code),
    requestId: text(envelope, "request_id", requestId),
    retryable: envelope ? envelope.retryable === true : status >= 500,
  });
}
