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

import http from "node:http";
import type { Socket } from "node:net";
import { CLIENT_HEADERS } from "./version.ts";
import { DEFAULT_ENGINE_URL, DOC_PATH, EngineConnectionLost, EngineError, EngineIdentityUnproven, EngineNotRunning, EngineStarting, EngineTimeout, fromAnswer } from "./errors.ts";
import { ROUTES } from "./generated/models.ts";
import * as proof from "./proof.ts";
import { HELD, type Answer } from "./wire.ts";

export { HELD, type Answer };

export const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["127.0.0.1"]);
export const MAX_ANSWER_BYTES = 4 * 1024 * 1024;
export const TOKEN_HEADER = "x-blackbox-token";
/** Asked first on every connection; from the generated route table, like every other path (S1). */
const HEALTH_PATH = ROUTES.find((route) => route.operation === "health.get")!.path;
/** Connect errors that mean nothing listens on the port (as good as refused). */
const UNREACHABLE: ReadonlySet<string> = new Set(["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "EADDRNOTAVAIL"]);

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

interface Raw { status: number; data: Buffer; requestId: string; retryAfter: number | null; replayed: boolean; socket: Socket | null }

/** The longest wait a Retry-After is read as (a day): a larger or malformed value is no wait named. */
export const MAX_RETRY_AFTER = 86_400;

/** The two forms a Retry-After is read in, ASCII only, as the Python client: whole seconds, or an HTTP date in its one
 * fixed form (IMF-fixdate, RFC 9110 §5.6.7). */
const SECONDS = /^[0-9]{1,9}$/;
const HTTP_DATE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] GMT$/;

/** A `Retry-After` header's wait in seconds, read strictly: whole seconds from 0 to a day, or an HTTP date (the
 * seconds from *now* to then: 0 once past, rounded up). Anything else (a negative, fractional or huge number, another
 * date form, text) names no wait. */
export function retryAfterOf(value: string | string[] | undefined, now: number = Date.now()): number | null {
  const text = (typeof value === "string" ? value : "").trim();
  let seconds: number;
  if (SECONDS.test(text)) seconds = Number(text);
  else if (HTTP_DATE.test(text)) {
    const then = Date.parse(text);
    if (Number.isNaN(then) || new Date(then).toUTCString() !== text) return null;   // a day that does not exist (31 Feb)
    seconds = Math.max(0, Math.ceil((then - now) / 1000));
  } else return null;
  return seconds <= MAX_RETRY_AFTER ? seconds : null;
}

export class Transport {
  readonly baseUrl: string;

  constructor(readonly host: string, readonly port: number, readonly timeoutMs = 5000) {
    if (!LOOPBACK_HOSTS.has(host)) throw new Error(`the engine is reached on 127.0.0.1 only, not ${JSON.stringify(host)}`);
    if (!Number.isInteger(port) || port <= 0 || port >= 65536) throw new Error(`not a port: ${port}`);
    this.baseUrl = `http://${host}:${port}`;
  }

  async send(method: string, path: string, options: SendOptions = {}): Promise<Answer> {
    const search = options.query && Object.keys(options.query).length ? "?" + new URLSearchParams(options.query) : "";
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    if (!options.owner) return this.answer(await this.once(method, path + search, options.body, { ...options.headers }, false, timeoutMs));
    // One socket for the proof and the request: a keep-alive agent that may hold only one.
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    try {
      const proven = await this.prove(agent, options.owner, timeoutMs);
      // From here the agent may open no new connection: the credential can only go on the proven socket.
      (agent as unknown as { createConnection: unknown }).createConnection = (_options: unknown, created: (error: Error) => void) => {
        process.nextTick(() => created(new EngineIdentityUnproven("the engine closed the proven connection; the credential was not sent on another one")));
        return undefined;
      };
      const raw = await this.once(method, path + search, options.body, { ...options.headers, [TOKEN_HEADER]: proof.bearer(options.owner.key) },
                                  agent, timeoutMs, proven);
      return this.answer(raw);
    } finally {
      agent.destroy();
    }
  }

  /** Ask for a signed nonce on the agent's socket; resolve to that socket when the engine proved itself on it. */
  private async prove(agent: http.Agent, owner: OwnerProof, timeoutMs: number): Promise<Socket> {
    const nonce = proof.newNonce();
    const raw = await this.once("GET", `${HEALTH_PATH}?${new URLSearchParams({ nonce })}`, undefined, {}, agent, timeoutMs);
    let body: unknown = {};
    try { body = JSON.parse(raw.data.toString("utf8")); } catch { body = {}; }
    if (raw.status !== 200) {
      // WHY "starting" passes and nothing else does: inside its start window the engine has not taken its port, so it
      // can sign for none and says so (503 engine_starting). That is "not yet", never "proven": no credential was
      // sent, the next connection proves again. Its help link is the default engine's page (the identity errors' rule).
      const refused = fromAnswer(raw.status, body, DEFAULT_ENGINE_URL, raw.requestId, raw.retryAfter);
      if (refused instanceof EngineStarting) throw refused;
    }
    const signed = body && typeof body === "object" ? (body as { proof?: unknown }).proof ?? null : null;
    if (raw.status !== 200 || !raw.socket || !proof.verify(owner.key, nonce, owner.port, owner.instanceId, signed)) {
      throw new EngineIdentityUnproven(`the program on port ${this.port} could not prove it is the recorded engine; the credential was not sent`);
    }
    return raw.socket;
  }

  /** One request and its whole raw answer. With `mustUse`, the request is refused unless it goes on that socket. */
  private once(method: string, path: string, body: unknown, extra: Record<string, string>, agent: http.Agent | false,
               timeoutMs: number, mustUse?: Socket): Promise<Raw> {
    const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8");
    const headers: Record<string, string> = { ...CLIENT_HEADERS, accept: "application/json", ...extra };
    if (data) { headers["content-type"] = "application/json"; headers["content-length"] = String(data.length); }
    return new Promise((resolve, reject) => {
      let socket: Socket | null = null;
      const request = http.request({ host: this.host, port: this.port, method, path, headers, agent }, (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        // J11: a stream error (the line cut mid-answer) is a lost connection, never an unhandled crash.
        const lost = () => reject(new EngineConnectionLost(`the engine on port ${this.port} cut its answer short`, { baseUrl: this.baseUrl }));
        response.on("error", lost);
        response.on("aborted", lost);
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_ANSWER_BYTES) { request.destroy(); reject(this.engineError("the engine's answer is larger than the client reads")); return; }
          chunks.push(chunk);
        });
        response.on("end", () => {
          if (response.complete === false) { lost(); return; }
          const rid = response.headers["x-request-id"];
          resolve({ status: response.statusCode ?? 0, data: Buffer.concat(chunks), requestId: typeof rid === "string" ? rid : "",
                    retryAfter: retryAfterOf(response.headers["retry-after"]),
                    replayed: String(response.headers["idempotent-replayed"] ?? "").trim().toLowerCase() === "true", socket });
        });
      });
      request.on("socket", (given: Socket) => {
        socket = given;
        if (mustUse && given !== mustUse) {
          request.destroy(new EngineIdentityUnproven("the engine closed the proven connection; the credential was not sent on another one"));
        }
      });
      request.setTimeout(timeoutMs, () => request.destroy(new EngineTimeout(`the engine on port ${this.port} did not answer in time`, { baseUrl: this.baseUrl })));
      request.on("error", (error) => {
        // Only a REFUSED connection (or no route to the host) is "not running"; anything after the engine took
        // the connection — a reset, a hang-up — is lost, and a check() blocks on it.
        const code = (error as NodeJS.ErrnoException).code ?? "";
        if (error instanceof EngineTimeout || error instanceof EngineIdentityUnproven) reject(error);
        else if (UNREACHABLE.has(code)) reject(new EngineNotRunning(`nothing answers on port ${this.port}`, { baseUrl: this.baseUrl }));
        else reject(new EngineConnectionLost(`the connection to the engine on port ${this.port} ended without an answer (${code || error.message})`, { baseUrl: this.baseUrl }));
      });
      request.end(data);
    });
  }

  private engineError(message: string, status = 0, requestId = ""): EngineError {
    return new EngineError(message, { status, requestId, docUrl: this.baseUrl + DOC_PATH + "internal" });
  }

  private answer(raw: Raw): Answer {
    const { status, requestId } = raw;
    let body: unknown = {};
    const text = raw.data.toString("utf8").trim();
    if (text) {
      try { body = JSON.parse(text); }
      catch { if (status < 400) throw this.engineError("the engine's answer is not JSON", status, requestId); }
    }
    if (status >= 300 && status < 400) throw this.engineError(`the engine answered a redirect (${status}); it is never followed`, status, requestId);
    if (status >= 400 && status !== HELD) throw fromAnswer(status, body, this.baseUrl, requestId, raw.retryAfter);
    return { status, body, requestId, replayed: raw.replayed };
  }
}
