/**
 * `bb.agent(name)`: protect your own agent or bot with the same judgement every coding agent gets — the
 * same as the Python client's `Agent`.
 *
 *   const agent = bb.agent("my-trading-bot");                 // fail-open; { onUnavailable: "block" } fails closed
 *   const runShell = agent.guard((command: string) => exec(command), { tool: "bash" });
 *   await runShell("make rebalance");                          // checked first; throws Blocked when refused
 *
 * The guard runs the call on allow and flag, throws `Blocked` on block, and on ask waits up to `askTimeoutMs`
 * for the person (no answer is no). COOPERATIVE, NOT A BOUNDARY (S3): Blackbox's hooks and sandbox guard the
 * rest. Each check carries `custom:<name>`, so a developer's agent never names a catalogue agent.
 */

import { Blocked } from "./errors.ts";
import type * as m from "./generated/models.ts";

export const NAME = /^[a-z0-9][a-z0-9-]{0,47}$/;
export const PREFIX = "custom:";
/** The tools the engine reads a shell command from (its `shell_shapes.SHELL_TOOLS`; a test keeps the two equal). */
export const SHELL_TOOLS: ReadonlySet<string> = new Set(["terminal", "shell", "bash", "run_command", "exec", "command",
  "powershell", "pwsh", "powershell.exe", "pwsh.exe"]);

/**
 * What a guarded call is checked as when no `describe` is given. JavaScript can not read a function's argument names,
 * so only these are read for you, each the way the Python client's guard sends it: no argument (`{}`), one plain object
 * (its fields are the arguments), and a shell tool's one string (`{ command }`, what the engine's shell checks read). Any other
 * call throws instead of being checked with arguments the engine does not read (the code-quality review: `{ args }`
 * hid a shell command from every check).
 */
export function describedByDefault(tool: string): (...args: unknown[]) => Record<string, unknown> {
  return (...args: unknown[]) => {
    const [only] = args;
    if (args.length === 0) return {};
    if (args.length === 1 && only !== null && typeof only === "object" && Object.getPrototypeOf(only) === Object.prototype) {
      return only as Record<string, unknown>;
    }
    if (args.length === 1 && typeof only === "string" && SHELL_TOOLS.has(tool.toLowerCase())) return { command: only };
    throw new TypeError(`guard("${tool}"): give describe to name this call's arguments; it was not run`);
  };
}
const POLL_MS = 500;

export interface AgentOptions {
  onUnavailable?: "allow" | "block";
  askTimeoutMs?: number;
}

/** What an agent needs from its client. */
export interface AgentHost {
  check(tool: string, args?: Record<string, unknown>, options?: { cwd?: string; timeoutMs?: number;
    onUnavailable?: "allow" | "block"; agent?: string }): Promise<m.Verdict>;
  permissions: { asks: { list(): Promise<{ items: readonly m.Ask[] }> } };
  /** The proven engine's address, for the help link of a refusal on its verdict ("" before it answered). */
  readonly engineUrl?: string;
}

export class Agent {
  readonly label: string;
  readonly onUnavailable: "allow" | "block";
  readonly askTimeoutMs: number;

  constructor(private readonly host: AgentHost, readonly name: string, options: AgentOptions = {}) {
    if (typeof name !== "string" || !NAME.test(name)) {
      throw new Error("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'");
    }
    this.label = PREFIX + name;
    this.onUnavailable = options.onUnavailable ?? "allow";
    this.askTimeoutMs = options.askTimeoutMs ?? 0;
  }

  /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
  check(tool: string, args: Record<string, unknown> = {}, options: { cwd?: string; timeoutMs?: number } = {}): Promise<m.Verdict> {
    return this.host.check(tool, args, { ...options, onUnavailable: this.onUnavailable, agent: this.label });
  }

  /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
  guard<A extends unknown[], R>(fn: (...args: A) => R | Promise<R>,
      options: { tool?: string; describe?: (...args: A) => Record<string, unknown> } = {}): (...args: A) => Promise<R> {
    const tool = options.tool ?? (fn.name || "call");
    const describe: (...args: A) => Record<string, unknown> = options.describe ?? describedByDefault(tool);
    return async (...args: A): Promise<R> => {
      await this.admit(await this.check(tool, describe(...args)));
      return fn(...args);
    };
  }

  private async admit(verdict: m.Verdict): Promise<void> {
    if (verdict.decision === "allow" || verdict.decision === "flag") return;
    if (verdict.decision === "ask" && verdict.ask_id && await this.answeredYes(verdict.ask_id)) return;
    throw new Blocked(verdict.message || verdict.reason || "Blackbox refused this call", verdict,
                      { code: "blocked", baseUrl: this.host.engineUrl });
  }

  private async answeredYes(askId: string): Promise<boolean> {
    const deadline = Date.now() + this.askTimeoutMs;
    for (;;) {
      const state = (await this.host.permissions.asks.list()).items.find((ask) => ask.id === askId)?.state ?? "";
      if (state === "allowed" || state === "denied" || state === "expired" || Date.now() >= deadline) return state === "allowed";
      await new Promise((done) => setTimeout(done, POLL_MS));
    }
  }
}
