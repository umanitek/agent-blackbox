/**
 * Ask the Blackbox on this machine what it makes of a tool call (2026-11-20).
 *
 * WHY: this plugin carried its own copy of Blackbox's checks, and the copy fell behind — a real
 * OpenClaw agent installed a package the verified threat graph lists as malware and read a wallet
 * key while Hermes blocked both on the same machine. The verified-graph lookups, the shields
 * (wallet key stores) and the operator's local overrides live in Blackbox's Python; instead of a
 * second copy, the plugin asks Blackbox's local service (`POST /api/guard/verdict`, the SAME
 * judgement a Hermes agent's hook makes) and applies the answer.
 *
 * It asks through the engine SDK (DEC-283): the TypeScript client's agent connection (`connect({ asAgent: true })`,
 * which reads no key) and the v1 contract's `POST /api/v1/check`, whose answer is mapped back onto the verdict this
 * plugin reads (`fromV1`). An engine older than v1 (404) is asked on the route it had, `POST /api/guard/verdict`
 * (`LegacyVerdictClient`, unchanged) — an upgrade can leave the older engine running for a moment.
 *
 * A service that is not running never stops the agent, and never leaves it unjudged either: the plugin Blackbox installed
 * judges the call in a process of its own, as it does for every hooked agent (`localVerdict.ts`), within the same
 * budget. Only when that can not run (no runner installed, a damaged Blackbox) is the answer null, and the plugin's own
 * checks decide. A service that is there and does not answer in time returns LATE. Every other failure for this call (an
 * error status, an answer that is not a verdict, a connection cut, a call this process can not even write out) asks
 * the service about a plain call: judged means THIS call was the cause, UNREAD; an error status for the plain call too
 * means the service is broken for every call, null (fail-open, the log says so); anything else can not be told apart
 * from a call made to fail, UNREAD. The caller refuses LATE and UNREAD, as Blackbox refuses a call it did not judge.
 * Each call asks again.
 *
 * Before it asks, it proves that the listener is Blackbox (DEC-176). A proof that did not finish in time says nothing
 * about the listener, only that the computer is busy: UNPROVEN_IN_TIME, never null, which would skip Blackbox (BB-208).
 * The caller refuses the call in Block mode, and records it in Audit.
 *
 * The service answers local processes; a web page is refused by its Origin check. No token is sent: an agent's
 * runtime asks about its own calls only, and the change token belongs to the person and Blackbox's own programs (one
 * connection rule, BB-PENDING-d11842: the token came from `GET /api/session`, which gives it to paired browsers only,
 * so every ask was refused and the plugin fell back to its own checks).
 *
 * Its imports: the loopback request (localHttp.ts) for the older route, the local judgement (localVerdict.ts), and the
 * engine SDK's committed build.
 *
 * Usage:
 *   const verdicts = new VerdictClient("http://127.0.0.1:9700");
 *   const verdict = await verdicts.ask("exec", { command: "npm install left-pad" });
 *   if (verdict === LATE) { ...refuse the call... }
 *   if (verdict === UNPROVEN_IN_TIME) { ...refuse the call in Block mode, else record it and use the built-in checks... }
 *   if (verdict === null) { ...use the built-in checks... }
 *   verdict.findings, verdict.blocked, verdict.decision, verdict.message
 */

import { BlackboxError, EngineNotRunning, EngineTimeout, EngineTooOld, NotFound, connect, proveListenerInTime, type ListenerProof } from "../../../plugins/blackbox/sdk/typescript/dist/index.js";
import { connect as openSocket } from "node:net";
import { localFetch } from "./localHttp.js";
import { localVerdict } from "./localVerdict.js";

/** One finding as Blackbox's Python writes it (`Finding.to_dict()`); only these fields are read. */
export interface RemoteFinding {
  identifier: string;
  category: string;
  severity: string;
  title: string;
  tool_name?: string | null;
  matched?: string;
  evidence?: string;
  confirmed?: boolean;
  source?: string;
  kind?: string | null;
  fields?: Record<string, unknown>;
}

/** Blackbox's answer for one tool call. */
export interface RemoteVerdict {
  findings: RemoteFinding[];
  /** Identifiers of the findings that block this call (empty unless Block mode applies). */
  blocked: string[];
  /** "", "flag", "flag (local override)" or "block". */
  decision: string;
  /** What the agent is told when blocked. */
  message: string;
}

type Fetch = (url: string, init?: Record<string, unknown>) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/** How long one question may take: the same budget every other agent's hook has (`judge_here.BUDGET_SECONDS`). */
export const VERDICT_TIMEOUT_MS = 6500;
/** What the listener's proof leaves of that for the verdict itself (at most half of a shorter budget). */
const VERDICT_SHARE_MS = 1500;
/** The answer when the listener could not be proven to be Blackbox in time (module doc). */
export const UNPROVEN_IN_TIME = "unproven-in-time";
/** The answer to a call that could not be judged in time: refused. */
export const LATE = "late";
/** What the agent is told then (the hook runner's `NOT_CHECKED_IN_TIME`). */
export const LATE_MESSAGE =
  "Blackbox could not check this action in time, so it was refused. The computer may be very busy, or the action takes long to read: try it again, or in smaller steps.";
/** The one failure that means "the service is not running": nothing listens at the address. */
const NOT_RUNNING = "ECONNREFUSED";
/** The service could not read the call: too large, or not a body it can parse. It was not judged. */
const NOT_READ = new Set([400, 413]);
/** The answer to a call the service could not read: refused, as a late one. */
export const UNREAD = "unread";
/** What the agent is told then. */
export const UNREAD_MESSAGE =
  "Blackbox could not read this action in full, so it was refused. Write it more simply, or split it into smaller steps, and try again.";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The answer when it has the shape promised, else null (never trust a half-formed verdict). */
export function readVerdict(body: unknown): RemoteVerdict | null {
  if (!isRecord(body) || !Array.isArray(body.findings) || !Array.isArray(body.blocked)) return null;
  const findings: RemoteFinding[] = [];
  for (const row of body.findings) {
    if (!isRecord(row)) return null;
    const { identifier, category, severity, title } = row;
    if (typeof identifier !== "string" || typeof category !== "string" || typeof severity !== "string" || typeof title !== "string") return null;
    findings.push(row as unknown as RemoteFinding);
  }
  const known = new Set(findings.map((finding) => finding.identifier));
  const blocked = body.blocked.filter((id): id is string => typeof id === "string" && known.has(id));
  if (blocked.length !== body.blocked.length) return null;   // a block must name a finding it comes with
  return {
    findings,
    blocked,
    decision: typeof body.decision === "string" ? body.decision : "",
    message: typeof body.message === "string" ? body.message : "",
  };
}

/** The older engine's route, asked exactly as before the move (DEC-297: the move changes no behaviour). */
export class LegacyVerdictClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: Fetch;
  private readonly timeoutMs: number;

  /** `fetchImpl` and `timeoutMs` are seams for tests; an empty `baseUrl` means "never ask". */
  constructor(baseUrl: string, fetchImpl?: Fetch, timeoutMs: number = VERDICT_TIMEOUT_MS) {
    this.baseUrl = (baseUrl || "").replace(/\/+$/, "");
    this.fetchImpl = fetchImpl ?? (localFetch as unknown as Fetch);   // never through a proxy (localHttp.ts)
    this.timeoutMs = timeoutMs;
  }

  /**
   * Blackbox's verdict for this call; `LATE` when the service was there and did not answer in time; `UNREAD` when it
   * did not judge this call while it judges others (or that can not be told); null only when it is not running, or
   * answers every call with an error (the plugin's own checks then decide). Every call asks again.
   */
  async ask(toolName: string, args: unknown): Promise<RemoteVerdict | typeof LATE | typeof UNREAD | null> {
    if (!this.baseUrl || typeof this.fetchImpl !== "function") return null;
    const signal = AbortSignal.timeout(this.timeoutMs);
    try {
      return await this.askOnce(toolName, args, signal);
    } catch (error) {
      if (signal.aborted) return LATE;
      if (notRunning(error)) return null;
    }
    return this.afterFailure(signal);
  }

  /** What a failure for one call means, told by a plain call (see the module doc). */
  private async afterFailure(signal: AbortSignal): Promise<typeof LATE | typeof UNREAD | null> {
    try {
      return (await this.plainCall(signal)) === "error-status" ? null : UNREAD;
    } catch (error) {
      if (signal.aborted) return LATE;
      return notRunning(error) ? null : UNREAD;
    }
  }

  private async askOnce(toolName: string, args: unknown, signal: AbortSignal): Promise<RemoteVerdict | typeof LATE | typeof UNREAD | null> {
    // JSON.stringify throws on a call nested deeper than this process can write out (OpenClaw read it in): it is
    // caught in ask() and judged as any other failure, never handed to the plugin's shallower checks.
    const response = await this.fetchImpl(`${this.baseUrl}/api/guard/verdict`, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tool_name: toolName, args }),
    });
    if (NOT_READ.has(response.status)) return UNREAD;
    const verdict = response.ok ? readVerdict(await response.json()) : null;
    if (verdict) return verdict;
    return this.afterFailure(signal);   // an error status, or an answer that is not a verdict
  }

  /** "judged" when the service judges a plain, harmless call now; "error-status" when it answers it with an error
   * status (broken for every call); throws, or "not-a-verdict", when that can not be told. */
  private async plainCall(signal: AbortSignal): Promise<"judged" | "error-status" | "not-a-verdict"> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/guard/verdict`, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tool_name: "exec", args: { command: "ls" } }),
    });
    if (!response.ok) return "error-status";
    return readVerdict(await response.json()) !== null ? "judged" : "not-a-verdict";
  }
}

/** Whether *error* says nothing listens at the address (the service is not running). */
function notRunning(error: unknown): boolean {
  const code = (error as { code?: unknown; cause?: { code?: unknown } } | null);
  return code?.code === NOT_RUNNING || code?.cause?.code === NOT_RUNNING;
}

/** What the SDK's agent connection gives this client: one request at a time (a test passes a fake). */
export interface Link {
  request(method: string, path: string, options?: { body?: unknown; timeoutMs?: number }): Promise<{ status: number; body: unknown }>;
}

/** The v1 contract's tier, as the source a finding row names (`detection.Finding.source`). */
/**
 * Each v1 Finding tier as the source this plugin's checks read. `local` (Blackbox's own checks of this machine:
 * secrets, the engine, the root helper, the model review) is `secret`, a source NEVER_SHARED_SOURCES keeps on the
 * machine; a tier this plugin does not know is `secret` too, never `community` — a match it might report (BB-127).
 */
const SOURCE_OF_TIER: Record<string, string> = {
  verified: "public", community: "community", heuristic: "heuristic", custom: "custom", local: "secret",
};
const UNKNOWN_TIER_SOURCE = "secret";
const V1_DECISIONS = new Set(["allow", "flag", "ask", "block"]);

/** One v1 `Finding` as the row this plugin reads; null when it lacks what every finding has. */
function remoteFinding(row: unknown): RemoteFinding | null {
  if (!isRecord(row)) return null;
  const { id, category, severity, title } = row;
  if (typeof id !== "string" || typeof category !== "string" || typeof severity !== "string" || typeof title !== "string") return null;
  const text = (value: unknown): string => (typeof value === "string" ? value : "");
  return {
    identifier: id, category, severity, title,
    tool_name: text(row.tool) || null,
    matched: text(row.matched),
    evidence: text(row.evidence),
    confirmed: row.confirmed === true,
    source: SOURCE_OF_TIER[String(row.tier)] ?? UNKNOWN_TIER_SOURCE,
    kind: text(row.kind) || null,
    fields: isRecord(row.fields) ? row.fields : {},
  };
}

/** The v1 decision as the guard's word: `ask` is refused as a block (a call that waits for the person is not one to
 * run unasked); a local override's flag keeps its words. */
function remoteDecision(decision: string, overridden: boolean): string {
  if (decision === "allow") return "";
  if (decision === "flag") return overridden ? "flag (local override)" : "flag";
  return "block";
}

/** A v1 `Verdict` as the verdict this plugin reads, when it has the shape promised; else null. */
export function fromV1(body: unknown): RemoteVerdict | null {
  if (!isRecord(body) || !Array.isArray(body.findings) || typeof body.decision !== "string" || !V1_DECISIONS.has(body.decision)) return null;
  const rows: unknown[] = body.findings;
  const findings = rows.map(remoteFinding);
  if (findings.some((finding) => finding === null)) return null;
  const read = findings as RemoteFinding[];
  const blocked = read.filter((_, index) => (rows[index] as Record<string, unknown>).blocking === true)
    .map((finding) => finding.identifier);
  return { findings: read, blocked, decision: remoteDecision(body.decision, body.overridden === true),
           message: typeof body.message === "string" ? body.message : "" };
}

/** The port a dashboard URL names (the default when it names none). */
function portOf(baseUrl: string): number {
  const match = /^https?:\/\/[^/:]+:(\d{2,5})(?:\/|$)/.exec(baseUrl);
  return match ? Number(match[1]) : 9700;
}

/** Whether nothing listens on *port* (the connection is refused): Blackbox is stopped, whatever its record says. Any
 * other outcome, no answer within 500 ms included, is false: something may be there. */
function nobodyListens(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = openSocket({ host: "127.0.0.1", port });
    const finish = (refused: boolean): void => { socket.destroy(); resolve(refused); };
    socket.setTimeout(500, () => finish(false));
    socket.once("connect", () => finish(false));
    socket.once("error", (error) => finish(notRunning(error)));
  });
}

/** Proves the listener within *timeoutMs* (the SDK's `proveListenerInTime`; a test passes its own). */
type Prove = (timeoutMs: number) => ListenerProof | "timed-out" | Promise<ListenerProof | "timed-out">;

/** Judges a call here, within *timeoutMs*, when the service did not (`localVerdict`; a test passes its own). */
type JudgeHere = (toolName: string, args: unknown, timeoutMs: number) => Promise<RemoteVerdict | typeof LATE | typeof UNREAD | null>;

export class VerdictClient {
  private readonly baseUrl: string;
  private readonly judgeHere: JudgeHere;
  private readonly timeoutMs: number;
  private readonly legacy: LegacyVerdictClient;
  private readonly prove: Prove;
  /** The proof being waited for: calls made meanwhile share it, so a busy computer runs one lookup, not one a call. */
  private proving: Promise<ListenerProof | "timed-out"> | null = null;
  private linkPromise: Promise<Link> | null;
  /** Why the last call was not asked: the listener was not proven to be Blackbox's ("" when it was asked). */
  lastUnproven: "" | "not-ours" | "could-not-tell" | "timed-out" = "";

  /** `home` is Blackbox's data folder, where the runner that judges here is installed ("": none, so null as before).
   * `link` (an SDK connection), `fetchImpl` (the older route's), `prove` (the listener's proof), `judgeHere` and
   * `timeoutMs` are seams for tests; an empty `baseUrl` means "never ask". */
  constructor(baseUrl: string, seams: { home?: string; link?: Link; fetchImpl?: Fetch; prove?: Prove; judgeHere?: JudgeHere } = {},
              timeoutMs: number = VERDICT_TIMEOUT_MS) {
    this.judgeHere = seams.judgeHere ?? ((toolName, args, within) => localVerdict(seams.home ?? "", toolName, args, within));
    this.baseUrl = (baseUrl || "").replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.legacy = new LegacyVerdictClient(this.baseUrl, seams.fetchImpl, timeoutMs);
    this.linkPromise = seams.link ? Promise.resolve(seams.link) : null;
    this.prove = seams.prove ?? ((within) => proveListenerInTime(portOf(this.baseUrl), within));
  }

  private link(): Promise<Link> {
    // connect() never raises when no engine answers; it connects on the next call (the SDK's contract). A connection
    // that failed (an engine too old for this SDK, say) is asked again on the next call: an upgrade then takes.
    this.linkPromise ??= (connect({ asAgent: true, port: portOf(this.baseUrl) }) as unknown as Promise<Link>)
      .catch((error) => { this.linkPromise = null; throw error; });
    return this.linkPromise;
  }

  /**
   * Blackbox's verdict for this call, with the module doc's policy unchanged (DEC-297): `LATE` when the engine was
   * there and did not answer in time; `UNREAD` when it did not judge this call while it judges others (or that can
   * not be told); `UNPROVEN_IN_TIME` when it could not be proven to be Blackbox in time; null only when it is not
   * running, or answers every call with an error, AND the call could not be judged here either. The proof, the service's
   * verdict and the one made here share the one budget. Every call asks again.
   */
  async ask(toolName: string, args: unknown): Promise<RemoteVerdict | typeof LATE | typeof UNREAD | typeof UNPROVEN_IN_TIME | null> {
    if (!this.baseUrl) return null;
    const deadline = Date.now() + this.timeoutMs;
    return await this.askService(toolName, args, deadline) ?? this.judgeHere(toolName, args, this.left(deadline));
  }

  /** The running service's verdict; null when there is none to be had from it. */
  private async askService(toolName: string, args: unknown, deadline: number): Promise<RemoteVerdict | typeof LATE | typeof UNREAD | typeof UNPROVEN_IN_TIME | null> {
    // DEC-176, as the hook runner: a verdict only from a listener proven to be Blackbox's engine. Any local program that
    // binds the port first (before the engine starts, after it stopped) would otherwise answer "allow" to every call.
    // Unproven: the answer is not taken and the call is judged here ("unchecked": only an OS with no lookup at
    // all, Windows; a Mac whose home has no lookup can not tell, U4).
    const proof = await Promise.race([this.proved(), this.stopped()]);
    if (proof === "stopped") return null;
    this.lastUnproven = proof === "proven" || proof === "unchecked" ? "" : proof;
    if (proof === "timed-out") return (await nobodyListens(portOf(this.baseUrl))) ? null : UNPROVEN_IN_TIME;
    if (this.lastUnproven) return null;
    try {
      const answer = await (await this.link()).request("POST", "/api/v1/check", { body: { tool: toolName, args }, timeoutMs: this.left(deadline) });
      return fromV1(answer.body) ?? await this.afterFailure(deadline);   // an answer that is not a verdict
    } catch (error) {
      // An engine older than v1, or older than this SDK needs (OpenClaw can update before the engine): asked on the
      // route it had (the Linux live proof: it was refused outright). WHY these four (BB-118, keyed on what the released
      // 1.9.1 and 1.9.2 really answer, LES-PENDING-ba087f): they write no engine.json, so connect() finds none
      // (EngineNotRunning), and their gate refuses every /api/v1 path with a BARE 403 before any router; a newer one
      // answers 404 or says it is too old. Their old verdict route answers; when nothing listens at all, it is null as
      // before (the plugin's own checks decide). Never a current engine's deliberate refusal (agent_not_trusted,
      // scope_refused, caller_unverified): that 403 is enveloped, and it is judged as any other failure below.
      if (error instanceof NotFound || error instanceof EngineTooOld || error instanceof EngineNotRunning
          || (error instanceof BlackboxError && error.status === 403 && !error.enveloped)) return this.legacy.ask(toolName, args);
      if (error instanceof EngineTimeout || Date.now() >= deadline) return LATE;
      if (error instanceof BlackboxError && NOT_READ.has(error.status)) return UNREAD;
      return this.afterFailure(deadline);   // an error status, a cut connection, a call this process can not write
    }
  }

  /** "stopped" as soon as nothing listens; never settles otherwise. WHY beside the proof: a slow proof of a stopped
   * service would spend the time the judgement made here needs. */
  private async stopped(): Promise<"stopped"> {
    return await nobodyListens(portOf(this.baseUrl)) ? "stopped" : new Promise(() => {});
  }

  private proved(): Promise<ListenerProof | "timed-out"> {
    const within = this.timeoutMs - Math.min(VERDICT_SHARE_MS, this.timeoutMs / 2);
    this.proving ??= Promise.resolve(this.prove(within)).finally(() => { this.proving = null; });
    return this.proving;
  }

  private left(deadline: number): number {
    return Math.max(1, deadline - Date.now());
  }

  /** What a failure for one call means, told by a plain call (the module doc). */
  private async afterFailure(deadline: number): Promise<typeof LATE | typeof UNREAD | null> {
    try {
      // An answer at all — judged (THIS call was the cause) or not a verdict (can not be told) — refuses the call.
      await (await this.link()).request("POST", "/api/v1/check", { body: { tool: "exec", args: { command: "ls" } }, timeoutMs: this.left(deadline) });
      return UNREAD;
    } catch (error) {
      if (error instanceof EngineTimeout || Date.now() >= deadline) return LATE;
      if (error instanceof EngineNotRunning) return null;
      return error instanceof BlackboxError && error.status >= 400 ? null : UNREAD;   // broken for every call: fail open
    }
  }
}
