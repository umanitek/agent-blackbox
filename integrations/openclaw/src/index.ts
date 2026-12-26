/**
 * Agent Blackbox — OpenClaw plugin.
 *
 * Mirrors the hermes blackbox plugin's detection and reports sightings to the
 * same local DKG threat graph. Rules come ONLY from the synced graph
 * (ruleset.ts); on an empty graph nothing is detected — by design.
 *
 * Hooks:
 *   before_tool_call   — detect escalation/dependency/injection over params;
 *                        block (block mode, >= block_severity) or observe+report
 *   after_tool_call    — observe how the call ended, scan its output; never blocks
 *   before_agent_run   — prompt-injection scan (needs allowConversationAccess)
 *   message_received   — observe inbound content for injection sightings
 *   session_start/end  — lifecycle observation
 *
 * Fail-open: any handler error is swallowed and the agent loop proceeds.
 */
import { sharingConsentInForce } from "./consent.js";
import { ensureCommunitySubscription, type MembershipState } from "./membership.js";
import { evidenceFor } from "./reportEvidence.js";
import { validateReport } from "./reportSchema.js";
import { loadOrCreateReporterKey } from "./reporterKey.js";
import { ReportSigner } from "./signing.js";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import type { OpenClawPluginApi } from "openclaw/plugin-sdk/plugin-entry";
import type {
  PluginHookAfterToolCallEvent,
  PluginHookBeforeAgentRunEvent,
  PluginHookBeforeAgentRunResult,
  PluginHookBeforeToolCallEvent,
  PluginHookBeforeToolCallResult,
  PluginHookMessageReceivedEvent,
  PluginHookSessionEndEvent,
  PluginHookSessionStartEvent,
} from "./hookTypes.js";
import {
  Finding,
  Ruleset,
  collectText,
  commandFromArgs,
  detectAll,
  detectCustomFileAccess,
  detectInjection,
  detectIoc,
  discoverInjection,
  discoverDependencyCandidates,
  fileAccessArg,
  isShellTool,
  parseDependencyInstalls,
  parseDownloads,
  parseShellReads,
} from "./detection.js";
import { DkgClient, DkgError } from "./dkgClient.js";
import { recordEvent, recordFinding, type ConvTurn, type FindingContext, type FindingOutcome } from "./audit.js";
import { nestedPastLimit, undecodableQuoting } from "./shellFiles.js";
import { LATE, LATE_MESSAGE, UNPROVEN_IN_TIME, UNREAD, UNREAD_MESSAGE, VerdictClient, type RemoteFinding } from "./verdictClient.js";
import { OUTAGE_MESSAGE, OWN_RULE, ownCoreTouched } from "./selfProtection.js";
import { BlackboxConfig, categoryAllows, resolveConfig } from "./config.js";
import { RulesetCache } from "./ruleset.js";
import {
  BlackboxSeverity,
  KIND_VULNERABILITY,
  SEVERITY_RANK,
  buildReportQuads,
  isAgentAddress,
  stableHash,
} from "./quads.js";
import { lookup as osvLookup } from "./osv.js";
import { sanitizeText } from "./redact.js";

const PLUGIN_ID = "blackbox";
const FRAMEWORK = "openclaw" as const;

/**
 * Idempotent-registration guard. OpenClaw has NO unsubscribe primitive, so a
 * second `register(api)` for the same host API must not double-wire hooks. A
 * hot reload supplies a fresh API/registry and must register again.
 */
let registeredApis = new WeakSet<object>();

interface BlackboxRuntime {
  cfg: BlackboxConfig;
  client: DkgClient;
  /** Asks the Blackbox on this machine for its verdict on a tool call (null = the plugin's own checks decide). */
  verdicts: VerdictClient;
  ruleset: RulesetCache;
  /** Cached reporter agent address, resolved lazily from the node (never the token). */
  reporterAddress?: string;
  log: (level: "debug" | "warn", msg: string, meta?: unknown) => void;
  dailyReports: { date: string; count: number };
  /** Per-identifier cooldown stamps (identifier → epoch ms of last sighting). Mirrors Python `audit.allow_report`. */
  recentReports: Map<string, number>;
  /** This node's report signer (reporter key + network id + the verified graph), resolved lazily; null = cannot sign. */
  signer?: ReportSigner | null;
  /** Subscription bookkeeping for the graph the community lives in (subscribe with shared memory, report lane). */
  membership: MembershipState;
  /**
   * Per-session conversation transcript (last N turns) so a tool-call finding —
   * which has no conversation access at `before_tool_call` — can still show the
   * surrounding turns. Local-only, bounded. Mirrors Python `hooks._last_convo`.
   */
  transcript: Map<string, ConvTurn[]>;
}

// --- Conversation context capture (local-only, redacted) -------------------
//
// Attach a redacted `context` snapshot to a finding so the dashboard modal can
// render the whole turn, not just the evidence fragment. Redaction + capping
// happen in `audit.boundedContext`; this stays LOCAL-only, never in
// `Finding.fields` or an SWM sighting.

const CONTEXT_TURNS = 12;
const MAX_TRACKED_SESSIONS = 256;

/** Best-effort session id off any hook event (absent on some hooks/SDKs). */
function sessionIdOf(event: unknown): string {
  const sid = (event as { sessionId?: unknown } | null | undefined)?.sessionId;
  return typeof sid === "string" ? sid : "";
}

interface AuditHookContext {
  sessionId?: string;
  sessionKey?: string;
  runId?: string;
  modelProviderId?: string;
  modelId?: string;
  channelId?: string;
  agentId?: string;
}

/**
 * Which agent of this OpenClaw profile is acting: the hook's own `agentId`, else the middle of
 * an `agent:<id>:<session>` session key. "" when OpenClaw does not say.
 */
function agentOf(event: unknown, ctx: AuditHookContext = {}): string {
  const fromEvent = (event as { agentId?: unknown; sessionKey?: unknown } | null | undefined) ?? {};
  if (typeof ctx.agentId === "string" && ctx.agentId) return ctx.agentId;
  if (typeof fromEvent.agentId === "string" && fromEvent.agentId) return fromEvent.agentId;
  const key = typeof fromEvent.sessionKey === "string" ? fromEvent.sessionKey : ctx.sessionKey ?? "";
  const parts = key.split(":");
  return parts[0] === "agent" && parts[1] ? parts[1] : "";
}

function sessionRefOf(event: unknown, ctx: AuditHookContext = {}): string {
  const eventSessionKey = (event as { sessionKey?: unknown } | null | undefined)?.sessionKey;
  return (
    sessionIdOf(event) ||
    ctx.sessionId ||
    (typeof eventSessionKey === "string" ? eventSessionKey : "") ||
    ctx.sessionKey ||
    ""
  );
}

/** Flatten a message's `content` (string or a list of text parts) to text. */
function messageText(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((it) =>
        typeof it === "string"
          ? it
          : it && typeof it === "object" && typeof (it as { text?: unknown }).text === "string"
            ? (it as { text: string }).text
            : "",
      )
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function normalizeRole(role: unknown): string {
  const r = String(role ?? "").toLowerCase();
  return r === "user" || r === "assistant" || r === "system" || r === "tool" ? r : "user";
}

/**
 * Build `[{role, text}]` from a conversation `messages` array; falls back to
 * `prompt` when messages are unavailable. Mirrors Python `hooks._conversation_turns`.
 */
function turnsFromMessages(messages: unknown, prompt?: unknown): ConvTurn[] {
  const turns: ConvTurn[] = [];
  const arr = Array.isArray(messages) ? messages : [];
  for (const m of arr.slice(-CONTEXT_TURNS * 3)) {
    if (!m || typeof m !== "object") continue;
    const text = messageText((m as { content?: unknown }).content).trim();
    if (!text) continue;
    turns.push({ role: normalizeRole((m as { role?: unknown }).role), text });
  }
  if (!turns.length) {
    const p = String(prompt ?? "").trim();
    if (p) turns.push({ role: "user", text: p });
  }
  return turns.slice(-CONTEXT_TURNS);
}

/** Replace the session transcript with the canonical conversation (bounded). */
function setTranscript(rt: BlackboxRuntime, sessionId: string, turns: ConvTurn[]): void {
  if (!sessionId || !turns.length) return;
  if (!rt.transcript.has(sessionId) && rt.transcript.size >= MAX_TRACKED_SESSIONS) rt.transcript.clear();
  rt.transcript.set(sessionId, turns.slice(-CONTEXT_TURNS));
}

/** Append one turn to the session transcript (bounded). */
function appendTranscript(rt: BlackboxRuntime, sessionId: string, turn: ConvTurn): void {
  if (!sessionId || !turn.text) return;
  let buf = rt.transcript.get(sessionId);
  if (!buf) {
    if (rt.transcript.size >= MAX_TRACKED_SESSIONS) rt.transcript.clear();
    buf = [];
    rt.transcript.set(sessionId, buf);
  }
  buf.push(turn);
  if (buf.length > CONTEXT_TURNS) buf.splice(0, buf.length - CONTEXT_TURNS);
}

function recentTranscript(rt: BlackboxRuntime, sessionId: string): ConvTurn[] {
  return sessionId ? (rt.transcript.get(sessionId) ?? []).slice() : [];
}

/** Re-report window. The KA name is stable per identifier+reporter, so a re-share
 * only refreshes dateModified — skip it. Mirrors Python audit.REPORT_COOLDOWN_SECS. */
const REPORT_COOLDOWN_MS = 6 * 3600 * 1000;

/** Drop expired cooldown stamps so the map stays small. */
function pruneRecentReports(rt: BlackboxRuntime, now: number): void {
  if (rt.recentReports.size <= 2048) return;
  for (const [identifier, ts] of rt.recentReports) {
    if (now - ts >= REPORT_COOLDOWN_MS) rt.recentReports.delete(identifier);
  }
}

/**
 * Apply the user's detection policy to raw findings. Two layers:
 *   1. Per-category policy (`detection.<category>.{enabled,minSeverity}`).
 *   2. Heuristic gate — discovery candidates additionally need `reportMinSeverity`.
 *
 * Custom rules (`source === "custom"`) bypass the category policy; graph-backed
 * findings skip the heuristic gate. Mirrors Python `hooks._flag_worthy`.
 */
function flagWorthy(cfg: BlackboxConfig, findings: Finding[]): Finding[] {
  const out: Finding[] = [];
  for (const f of findings) {
    if (f.source === "custom") {
      out.push(f);
      continue;
    }
    if (!categoryAllows(cfg, f.category, f.severity)) continue;
    if (f.source === "heuristic" && SEVERITY_RANK[f.severity] < SEVERITY_RANK[cfg.reportMinSeverity]) {
      continue;
    }
    out.push(f);
  }
  return out;
}

/**
 * Injection scan shared by `before_agent_run` and `message_received`: detect
 * graph-backed patterns, add built-in discovery candidates when enabled, then
 * apply the user's flag policy. One place so the two hooks can't drift.
 */
function scanInjection(rt: BlackboxRuntime, text: string): Finding[] {
  const ruleset = rt.ruleset.get();
  const findings = detectInjection(text, ruleset);
  if (rt.cfg.discover) findings.push(...discoverInjection(text, ruleset));
  return flagWorthy(rt.cfg, findings);
}

/**
 * Log routine file/download/package activity independently of whether it is a
 * threat. This mirrors Hermes `_record_activity` and stays fail-open.
 */
function recordToolActivity(
  rt: BlackboxRuntime,
  event: PluginHookBeforeToolCallEvent,
  ctx: AuditHookContext,
  params: Record<string, unknown>,
): void {
  try {
    const base = {
      session_id: sessionRefOf(event, ctx),
      run_id: event.runId ?? ctx.runId,
      tool_call_id: event.toolCallId,
    };
    const access = fileAccessArg(event.toolName, params);
    if (access) {
      recordEvent(rt.cfg.blackboxHome, "file_access", {
        ...base,
        tool: access.tool,
        path: access.path,
        mode: access.mode,
      });
      return;
    }
    if (!isShellTool(event.toolName)) return;
    const command = commandFromArgs(event.toolName, params);
    if (!command) return;
    for (const path of parseShellReads(command)) {
      recordEvent(rt.cfg.blackboxHome, "file_access", { ...base, tool: "shell", path, mode: "read" });
    }
    for (const url of parseDownloads(command)) {
      recordEvent(rt.cfg.blackboxHome, "file_access", { ...base, tool: "shell", path: url, mode: "download" });
    }
    for (const dep of parseDependencyInstalls(command)) {
      recordEvent(rt.cfg.blackboxHome, "dependency_install", { ...base, ...dep, tool: "shell" });
    }
  } catch {
    /* fail-open — visibility logging must never break the tool call */
  }
}

/**
 * Resolve + cache the reporter agent address via `GET /api/agent/identity`;
 * fails open to "node". NOT derived from the auth token — the node's true agent
 * address namespaces the per-submitter report URI.
 */
async function resolveReporter(rt: BlackboxRuntime): Promise<string | undefined> {
  if (rt.reporterAddress !== undefined) return rt.reporterAddress || undefined;
  try {
    const addr = await rt.client.reporterAddress();
    rt.reporterAddress = isAgentAddress(addr) ? addr : "";   // LES-003: a fallback identity is no identity
  } catch {
    rt.reporterAddress = "";
  }
  return rt.reporterAddress || undefined;
}

function today(): string {
  return new Date().toISOString().slice(0, 10);
}

function underDailyCap(rt: BlackboxRuntime): boolean {
  const d = today();
  if (rt.dailyReports.date !== d) {
    rt.dailyReports = { date: d, count: 0 };
  }
  return rt.dailyReports.count < rt.cfg.dailyReportLimit;
}

/** Sources whose findings never leave the machine (Python `NEVER_SHARED_SOURCES`). */
const NEVER_SHARED_SOURCES = new Set(["custom", "llm", "secret"]);

/**
 * The outbound gate chain for ONE finding — mirror of Python `CommunitySharePolicy.decide`
 * (first refusal wins; the reason goes to the debug log). Pure: no I/O but the consent file.
 */
function shareDecision(rt: BlackboxRuntime, finding: Finding, reporter: string | undefined,
                       evidence: Record<string, string | undefined>): [boolean, string] {
  if (!rt.cfg.report || !rt.cfg.contextGraphId) return [false, "community sharing disabled"];
  if (!sharingConsentInForce(rt.cfg.blackboxHome)) return [false, "community sharing is not turned on on this machine (`blackbox report --enable-sharing` turns it on)"];
  if (NEVER_SHARED_SOURCES.has(finding.source)) return [false, `source ${finding.source} never leaves the machine`];
  if ((finding.kind ?? finding.fields.kind) === "vulnerability" || (finding.category === "dependency" && (finding.kind ?? finding.fields.kind) !== "malware")) {
    return [false, "vulnerability findings stay in the local audit (decision 22)"];
  }
  if (finding.source === "community") return [false, "community-only match: flagged here, shared only by an explicit report"];
  if (!finding.identifier.trim()) return [false, "no identifier"];
  if (!reporter || !isAgentAddress(reporter)) return [false, "no resolved reporter identity"]; // LES-003: never a fallback
  try {
    validateReport({ identifier: finding.identifier, category: finding.category, severity: finding.severity, framework: FRAMEWORK, evidence });
  } catch (err) {
    return [false, `not a valid report, stays local: ${(err as Error).message}`];
  }
  return [true, "ok"];
}

/** This node's signer for the graph the community lives in, or null when it cannot sign (then it does not share — R0b). */
async function resolveSigner(rt: BlackboxRuntime): Promise<ReportSigner | null> {
  if (rt.signer !== undefined) return rt.signer;
  try {
    const network = await rt.client.networkId();
    if (!network) {
      rt.log("warn", "blackbox: cannot sign reports — the node reports no network id");
      return (rt.signer = null);
    }
    rt.signer = new ReportSigner(loadOrCreateReporterKey(rt.cfg.blackboxHome), network, rt.cfg.contextGraphId);
  } catch (err) {
    rt.log("warn", `blackbox: cannot sign reports — reporter key unusable: ${(err as Error).message}`);
    rt.signer = null;
  }
  return rt.signer;
}

/**
 * Report a sighting to the COMMUNITY graph (Refine R0/R1, KI-182 port): the Python
 * share policy, the R1 schema, the signed envelope, the explicit share lifecycle.
 * Fail-open, rate-limited by the daily cap + per-identifier cooldown. Reports carry
 * NO observed content. `event`/`toolName` say where the finding was met (its context).
 */
async function reportSighting(rt: BlackboxRuntime, finding: Finding, event: string, toolName?: string): Promise<void> {
  const reporter = await resolveReporter(rt);
  const evidence = evidenceFor(finding, event, toolName);
  const [ok, why] = shareDecision(rt, finding, reporter, evidence);
  if (!ok || reporter === undefined) {
    if (rt.cfg.report) rt.log("debug", `blackbox: not sharing ${finding.identifier}: ${why}`);
    return;
  }
  // Per-threat cooldown: skip a re-fire within the window. Mirrors Python `audit.allow_report`.
  const now = Date.now();
  const last = rt.recentReports.get(finding.identifier);
  if (last !== undefined && now - last < REPORT_COOLDOWN_MS) {
    rt.log("debug", `blackbox: report cooldown active for ${finding.identifier}`);
    return;
  }
  if (!underDailyCap(rt)) {
    rt.log("debug", "blackbox: daily report cap reached, dropping sighting");
    return;
  }
  // Stamp before the share so a burst of re-fires can't queue N shares in flight.
  rt.recentReports.set(finding.identifier, now);
  pruneRecentReports(rt, now);
  try {
    const signer = await resolveSigner(rt);
    if (!signer) return; // a node that cannot sign does not share (R0b)
    const log = (msg: string) => rt.log("debug", msg);
    await ensureCommunitySubscription(rt.client, rt.cfg.contextGraphId, rt.membership, log);
    const quads = buildReportQuads({
      identifier: finding.identifier,
      category: finding.category,
      severity: finding.severity,
      reporter,
      framework: FRAMEWORK,
      evidence,
      signer,
    });
    // KA name matches Python `_share_sighting`: stable per (identifier, reporter).
    const name = `report-${stableHash(finding.identifier + reporter, 16)}`;
    const result = await rt.client.shareReport(rt.cfg.contextGraphId, name, quads);
    if (result.idempotent) {
      rt.log("debug", `blackbox: report ${name} was already on the network (not re-sent)`);
      return;
    }
    rt.dailyReports.count += 1;
  } catch (err) {
    if (err instanceof DkgError) {
      rt.log("debug", `blackbox: sighting report failed (node): ${err.message}`);
      return;
    }
    rt.log("debug", `blackbox: sighting report error: ${(err as Error).message}`);
  }
}

/**
 * Findings that can block at/above the block threshold: confirmed public-graph
 * matches and custom rules. Community matches and discovery candidates only
 * alert/report. A `vulnerability`-kind threat NEVER blocks — only active malware
 * is stopped. Mirrors Python's `pre_tool_call` blocking filter.
 */
function meetsBlock(finding: Finding, cfg: BlackboxConfig): boolean {
  return (
    (finding.confirmed || finding.source === "custom") &&
    finding.kind !== KIND_VULNERABILITY &&
    finding.kind !== "historical" &&
    finding.category !== "ioc" &&
    SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[cfg.blockSeverity]
  );
}

function maxSeverity(findings: Finding[]): BlackboxSeverity {
  return findings.reduce<BlackboxSeverity>(
    (best, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best),
    "info",
  );
}

function blockMessage(findings: Finding[]): string {
  const worst = maxSeverity(findings);
  const titles = [...new Set(findings.map((f) => f.title))].slice(0, 3).join("; ");
  return `Blackbox blocked this action (${worst}): ${titles}`;
}

/**
 * Surface a flagged finding: record it locally AND report the sighting. Local
 * recording covers EVERY finding; `reportSighting` skips custom rules and applies
 * the daily cap / per-identifier cooldown.
 */
function observe(
  rt: BlackboxRuntime,
  event: string,
  finding: Finding,
  toolName?: string,
  context?: FindingContext,
  outcome: FindingOutcome = {},
): void {
  try {
    recordFinding(rt.cfg.blackboxHome, event, finding, toolName, context, outcome);
  } catch {
    /* fail-open — local logging must never break the loop */
  }
  void reportSighting(rt, finding, event, toolName);
}

// --- Judging a tool call -----------------------------------------------------

const REMOTE_SOURCES: ReadonlySet<string> = new Set(["public", "community", "heuristic", "custom"]);
const SEVERITIES: ReadonlySet<string> = new Set(Object.keys(SEVERITY_RANK));

/**
 * A finding Blackbox's own service returned, in this plugin's shape. A source this plugin does
 * not know (a shield's "secret", a reviewer's) becomes "custom": recorded locally, never shared.
 */
function findingFromRemote(remote: RemoteFinding, toolName: string): Finding {
  const source = REMOTE_SOURCES.has(remote.source ?? "") ? (remote.source as Finding["source"]) : "custom";
  return {
    identifier: remote.identifier,
    category: remote.category as Finding["category"],
    severity: (SEVERITIES.has(remote.severity) ? remote.severity : "high") as BlackboxSeverity,
    title: remote.title,
    toolName: remote.tool_name ?? toolName,
    matched: String(remote.matched ?? ""),
    evidence: String(remote.evidence ?? ""),
    confirmed: remote.confirmed === true,
    source,
    ...(remote.kind ? { kind: remote.kind } : {}),
    fields: (remote.fields ?? {}) as Finding["fields"],
  };
}

/** The rule an unread call is refused under (`detection.command_line.unread.MATCHED`). */
const UNREAD_RULE = "unread-call";

/** What the checks make of one tool call: the findings to flag, the ones that block, and what to tell the agent. */
interface Judged {
  findings: Finding[];
  blocking: Finding[];
  message: string;
}

/**
 * Judge one tool call. Blackbox's own service is asked first — the same judgement a Hermes agent gets (verified threat
 * graph, shields, local overrides). A call it did not answer in time, or could not read, is refused. One it was not
 * asked about, because this busy computer could not prove in time that it is Blackbox (BB-208), is refused in Block
 * mode; in Audit the plugin's own checks decide and a finding says Blackbox did not check it. When the service is not
 * running or broken, the plugin Blackbox installed judges the call here (localVerdict.ts); only when that can not run
 * either do this plugin's own checks decide, and the log says so.
 */
async function judgeToolCall(rt: BlackboxRuntime, toolName: string, params: Record<string, unknown>, ruleset: Ruleset): Promise<Judged> {
  const remote = await rt.verdicts.ask(toolName, params);
  if (remote === LATE) return refused(toolName, "no answer in time", LATE_MESSAGE);
  if (remote === UNREAD) return refused(toolName, "could not be read", UNREAD_MESSAGE);
  if (remote === UNPROVEN_IN_TIME) {
    const unchecked = refused(toolName, "Blackbox could not be reached safely in time", LATE_MESSAGE);
    if (rt.cfg.mode === "block") return unchecked;
    const own = ownChecks(rt, toolName, params, ruleset);
    return { ...own, findings: [...own.findings, ...unchecked.findings] };
  }
  if (remote) {
    const findings = remote.findings.map((row) => findingFromRemote(row, toolName));
    const blocked = new Set(remote.blocked);
    return { findings, blocking: findings.filter((f) => blocked.has(f.identifier)), message: remote.message };
  }
  return ownChecks(rt, toolName, params, ruleset);
}

/**
 * The plugin's own checks, for a call Blackbox's service did not judge (the log says so): detectAll + the protected
 * paths, then policy (flagWorthy) and the block rule (meetsBlock), plus the stand-in that keeps Blackbox's own core shut.
 */
function ownChecks(rt: BlackboxRuntime, toolName: string, params: Record<string, unknown>, ruleset: Ruleset): Judged {
  rt.log("warn", "blackbox: the service did not judge this call; the plugin's own checks did");
  const command = typeof params.command === "string" ? params.command : "";
  if (command && nestedPastLimit(command)) return refused(toolName, "nested too deep to read", UNREAD_MESSAGE);
  if (command && undecodableQuoting(command)) return refused(toolName, "quoted in a way it could not decode", UNREAD_MESSAGE);   // BB-123
  const raw = detectAll(toolName, params, ruleset, rt.cfg.discover);
  raw.push(...detectCustomFileAccess(toolName, params, rt.cfg.protectedPaths));
  const findings = flagWorthy(rt.cfg, raw);
  const blocking = rt.cfg.mode === "block" ? findings.filter((f) => meetsBlock(f, rt.cfg)) : [];
  // Blackbox's own core is refused in every mode. The full rule is the service's; while it is
  // not answering, the stricter stand-in applies so an outage is not a window (selfProtection.ts).
  const touched = ownCoreTouched(toolName, params, rt.cfg.dashboardUrl);
  if (!touched) return { findings, blocking, message: "" };
  const own = ownCoreFinding(toolName, touched);
  return { findings: [...findings, own], blocking: [...blocking, own], message: OUTAGE_MESSAGE };
}

/** A call that was not judged: refused, and shown to the person under the rule every agent's unread call has. */
function refused(toolName: string, evidence: string, message: string): Judged {
  const finding: Finding = {
    identifier: `fileaccess:${(toolName || "tool").trim().toLowerCase()}:${UNREAD_RULE}`,
    category: "escalation",
    severity: "critical",
    title: "Blackbox could not read this action in full, so it was not checked",
    toolName,
    matched: UNREAD_RULE,
    evidence,
    confirmed: false,
    source: "custom",
    fields: {},
  };
  return { findings: [finding], blocking: [finding], message };
}

/**
 * `judgeToolCall`, and a refusal when it fails on this call while a plain one is judged: the call's own content was
 * the cause, and it was not checked. Throws when a plain call fails too (Blackbox itself is broken: fail-open).
 */
async function judgedOrRefused(rt: BlackboxRuntime, toolName: string, params: Record<string, unknown>): Promise<Judged> {
  try {
    return await judgeToolCall(rt, toolName, params, rt.ruleset.get());
  } catch (err) {
    await judgeToolCall(rt, "exec", { command: "ls" }, rt.ruleset.get());
    return refused(toolName, `the judgement (${(err as Error)?.name ?? "error"})`,
      UNREAD_MESSAGE);
  }
}

function ownCoreFinding(toolName: string, evidence: string): Finding {
  return {
    identifier: `fileaccess:${(toolName || "tool").trim().toLowerCase()}:${OWN_RULE}`,
    category: "fileaccess",
    severity: "critical",
    title: "Change to Blackbox's own settings",
    toolName,
    matched: OWN_RULE,
    evidence,
    confirmed: false,
    source: "custom",
    fields: {},
  };
}

// --- Hook handlers ---------------------------------------------------------

function makeBeforeToolCall(rt: BlackboxRuntime) {
  return async (
    event: PluginHookBeforeToolCallEvent,
    hookCtx: AuditHookContext = {},
  ): Promise<PluginHookBeforeToolCallResult | void> => {
    let judged: Judged | undefined;   // known before anything is recorded: a failed record never drops a refusal
    try {
      const ruleset: Ruleset = rt.ruleset.get();
      const params = (event.params ?? {}) as Record<string, unknown>;
      judged = await judgedOrRefused(rt, event.toolName, params);
      recordEvent(rt.cfg.blackboxHome, "pre_tool_call", {
        agent: agentOf(event, hookCtx),
        session_id: sessionRefOf(event, hookCtx),
        run_id: event.runId ?? hookCtx.runId,
        tool_call_id: event.toolCallId,
        tool_name: event.toolName,
        args: params,
      });
      recordToolActivity(rt, event, hookCtx, params);
      const findings = judged.findings;

      // OSV auto-discovery runs OFF the blocking path so a network lookup never
      // delays the tool call. Fail-open.
      if (rt.cfg.discover && rt.cfg.osvLookup) {
        void discoverDependencyCandidates(event.toolName, params, ruleset, osvLookup)
          .then((candidates) => {
            for (const f of flagWorthy(rt.cfg, candidates)) observe(rt, "osv_discovery", f, event.toolName);
          })
          .catch(() => {
            /* fail-open — OSV discovery must never break the loop */
          });
      }

      if (findings.length === 0) return;

      // Conversation context: surrounding transcript turns + the scanned tool
      // input (for a `message` reply tool this input IS the agent's response).
      const ctx: FindingContext = {};
      const turns = recentTranscript(rt, sessionIdOf(event));
      if (turns.length) ctx.turns = turns;
      const inputText = collectText(params).join("\n");
      if (inputText.trim()) ctx.input = inputText;
      const context = ctx.turns || ctx.input ? ctx : undefined;

      // Record locally + report every finding (fire-and-forget; never blocks), each with what
      // was done about it and which agent of this profile did it.
      const agent = agentOf(event, hookCtx);
      const sessionId = sessionRefOf(event, hookCtx);
      for (const f of findings) {
        const decision = judged.blocking.includes(f) ? "block" : "flag";
        observe(rt, "before_tool_call", f, event.toolName, context, { decision, agent, sessionId });
      }
      if (judged.blocking.length > 0) {
        return { block: true, blockReason: judged.message || blockMessage(judged.blocking) };
      }
      return;
    } catch (err) {
      rt.log("debug", `blackbox: before_tool_call error: ${(err as Error).message}`);
      if (judged?.blocking.length) return { block: true, blockReason: judged.message || blockMessage(judged.blocking) };
      return; // fail-open
    }
  };
}

function makeAfterToolCall(rt: BlackboxRuntime) {
  return async (event: PluginHookAfterToolCallEvent, ctx: AuditHookContext = {}): Promise<void> => {
    try {
      recordEvent(rt.cfg.blackboxHome, "post_tool_call", {
        session_id: sessionRefOf(event, ctx),
        run_id: event.runId ?? ctx.runId,
        tool_call_id: event.toolCallId,
        tool_name: event.toolName,
        result: event.result, // recordEvent keeps how it ended, never this text (BB-318)
        error: event.error,
        duration_ms: event.durationMs,
      });
      if (event.error) {
        rt.log("debug", `blackbox: tool ${event.toolName} errored`, { error: sanitizeText(event.error, 300) });
        return;
      }

      // Tool output is untrusted input to the next model call. Scan it here so
      // web pages, MCP responses, email, and RAG results appear in Blackbox even
      // when the host's next-run hook does not expose intermediate tool turns.
      const resultText = collectText(event.result).join("\n");
      if (!resultText.trim()) return;
      const findings = scanInjection(rt, resultText);
      const inputIocs = new Set(detectIoc(event.toolName, event.params, rt.ruleset.get()).map((f) => f.identifier));
      findings.push(...flagWorthy(
        rt.cfg,
        detectIoc(event.toolName, event.result, rt.ruleset.get()).filter((f) => !inputIocs.has(f.identifier)),
      ));
      const context: FindingContext = { input: resultText };
      for (const f of findings) observe(rt, "post_tool_call", f, event.toolName, context);
    } catch {
      /* fail-open */
    }
  };
}

function makeBeforeAgentRun(rt: BlackboxRuntime) {
  return async (
    event: PluginHookBeforeAgentRunEvent,
    ctx: AuditHookContext = {},
  ): Promise<PluginHookBeforeAgentRunResult> => {
    try {
      recordEvent(rt.cfg.blackboxHome, "pre_api_request", {
        session_id: sessionRefOf(event, ctx),
        run_id: ctx.runId,
        provider: ctx.modelProviderId,
        model: ctx.modelId,
        channel: event.channelId ?? ctx.channelId,
      });
      const text = [event.prompt ?? "", ...collectText(event.messages)].join("\n");
      const findings = scanInjection(rt, text);

      // Warm the per-session transcript so later tool-call findings can show it.
      const turns = turnsFromMessages(event.messages, event.prompt);
      setTranscript(rt, sessionIdOf(event), turns);
      if (findings.length === 0) return { outcome: "pass" };

      const context: FindingContext | undefined = turns.length ? { turns } : undefined;
      for (const f of findings) observe(rt, "before_agent_run", f, undefined, context);

      if (rt.cfg.mode === "block") {
        const blocking = findings.filter((f) => meetsBlock(f, rt.cfg));
        if (blocking.length > 0) {
          return {
            outcome: "block",
            reason: `blackbox:prompt-injection:${blocking.map((f) => f.identifier).join(",")}`,
            message: "This request was blocked because it contained prompt-injection content.",
          };
        }
      }
      return { outcome: "pass" };
    } catch (err) {
      rt.log("debug", `blackbox: before_agent_run error: ${(err as Error).message}`);
      return { outcome: "pass" }; // fail-open
    }
  };
}

function makeMessageReceived(rt: BlackboxRuntime) {
  return async (event: PluginHookMessageReceivedEvent, ctx: AuditHookContext = {}): Promise<void> => {
    try {
      const text = event.content ?? "";
      // Record the inbound message as a user turn so a later finding can show it.
      const sid = sessionRefOf(event, ctx);
      recordEvent(rt.cfg.blackboxHome, "message_received", {
        session_id: sid,
        run_id: event.runId ?? ctx.runId,
        message_id: event.messageId,
        channel: ctx.channelId,
        content_length: text.length,
      });
      if (text) appendTranscript(rt, sid, { role: "user", text });
      const found = scanInjection(rt, text);
      if (!found.length) return;
      const turns = recentTranscript(rt, sid);
      const context: FindingContext | undefined = turns.length
        ? { turns }
        : text
          ? { turns: [{ role: "user", text }] }
          : undefined;
      for (const f of found) observe(rt, "message_received", f, undefined, context);
    } catch {
      /* fail-open — message_received is observation-only */
    }
  };
}

function makeSessionStart(rt: BlackboxRuntime) {
  return async (event: PluginHookSessionStartEvent, ctx: AuditHookContext = {}): Promise<void> => {
    rt.log("debug", `blackbox: session_start ${event.sessionId}`);
    recordEvent(rt.cfg.blackboxHome, "session_start", {
      session_id: event.sessionId,
      session_key: event.sessionKey ?? ctx.sessionKey,
      resumed_from: event.resumedFrom,
    });
    // Warm the ruleset so the first tool call has fresh rules.
    try {
      await rt.ruleset.sync();
    } catch {
      /* fail-open */
    }
  };
}

function makeSessionEnd(rt: BlackboxRuntime) {
  return async (event: PluginHookSessionEndEvent, ctx: AuditHookContext = {}): Promise<void> => {
    rt.log("debug", `blackbox: session_end ${event.sessionId} (${event.reason ?? "unknown"})`);
    recordEvent(rt.cfg.blackboxHome, "session_end", {
      session_id: event.sessionId,
      session_key: event.sessionKey ?? ctx.sessionKey,
      message_count: event.messageCount,
      duration_ms: event.durationMs,
      reason: event.reason ?? "unknown",
      next_session_id: event.nextSessionId,
    });
    rt.transcript.delete(event.sessionId);
  };
}

// --- Registration ----------------------------------------------------------

function buildRuntime(api: OpenClawPluginApi): BlackboxRuntime {
  const cfg = resolveConfig((api.pluginConfig ?? {}) as Record<string, unknown>);
  const client = new DkgClient({ url: cfg.dkgUrl, dkgHome: cfg.dkgHome });
  const ruleset = new RulesetCache({
    client,
    contextGraphId: cfg.contextGraphId,
    ttlSeconds: cfg.syncInterval,
    seedStateDir: cfg.blackboxHome,
  });
  const log = (level: "debug" | "warn", msg: string, meta?: unknown) => {
    try {
      const logger = api.logger as unknown as Record<string, ((m: string, x?: unknown) => void) | undefined>;
      const fn = logger?.[level] ?? logger?.info;
      if (typeof fn === "function") fn(msg, meta);
    } catch {
      /* logging must never throw */
    }
  };
  return {
    cfg,
    client,
    verdicts: new VerdictClient(cfg.dashboardUrl, { home: cfg.blackboxHome }),
    ruleset,
    log,
    dailyReports: { date: today(), count: 0 },
    recentReports: new Map<string, number>(),
    membership: {},
    transcript: new Map<string, ConvTurn[]>(),
  };
}

export function register(api: OpenClawPluginApi): void {
  // Idempotent guard: no unsubscribe primitive exists, so never double-wire.
  if (registeredApis.has(api)) {
    try {
      (api.logger as unknown as { debug?: (m: string) => void })?.debug?.(
        "blackbox: register() called again; skipping duplicate hook wiring",
      );
    } catch {
      /* ignore */
    }
    return;
  }
  registeredApis.add(api);

  const rt = buildRuntime(api);

  api.on("before_tool_call", makeBeforeToolCall(rt), { priority: 100 });
  api.on("after_tool_call", makeAfterToolCall(rt));
  api.on("before_agent_run", makeBeforeAgentRun(rt), { priority: 100 });
  api.on("message_received", makeMessageReceived(rt));
  api.on("session_start", makeSessionStart(rt));
  api.on("session_end", makeSessionEnd(rt));

  rt.log(
    "debug",
    `blackbox: registered (mode=${rt.cfg.mode}, cg=${rt.cfg.contextGraphId}, dkg=${rt.client.url})`,
  );
}

/** For tests: reset the process-level idempotency latch. */
export function __resetRegistrationGuardForTests(): void {
  registeredApis = new WeakSet<object>();
}

export default definePluginEntry({
  id: PLUGIN_ID,
  name: "Agent Blackbox",
  description:
    "Mirrors hermes blackbox detection in OpenClaw and reports sightings to the local DKG threat graph.",
  // No exclusive `kind` — hook-only plugin, must not claim a singleton slot
  // (memory | context-engine).
  register,
});

export { resolveConfig } from "./config.js";
// For the parity test that runs through the shipped bundle (tests/plugins/test_blackbox_openclaw_bundle.py).
export { detectCustomFileAccess } from "./detection.js";
export type { BlackboxConfig } from "./config.js";
