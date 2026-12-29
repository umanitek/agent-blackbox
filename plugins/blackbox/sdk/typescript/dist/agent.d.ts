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
import type * as m from "./generated/models.ts";
export declare const NAME: RegExp;
export declare const PREFIX = "custom:";
/** The tools the engine reads a shell command from (its `shell_shapes.SHELL_TOOLS`; a test keeps the two equal). */
export declare const SHELL_TOOLS: ReadonlySet<string>;
/**
 * What a guarded call is checked as when no `describe` is given. JavaScript can not read a function's argument names,
 * so only these are read for you, each the way the Python client's guard sends it: no argument (`{}`), one plain object
 * (its fields are the arguments), and a shell tool's one string (`{ command }`, what the engine's shell checks read). Any other
 * call throws instead of being checked with arguments the engine does not read (the code-quality review: `{ args }`
 * hid a shell command from every check).
 */
export declare function describedByDefault(tool: string): (...args: unknown[]) => Record<string, unknown>;
export interface AgentOptions {
    onUnavailable?: "allow" | "block";
    askTimeoutMs?: number;
}
/** What an agent needs from its client. */
export interface AgentHost {
    check(tool: string, args?: Record<string, unknown>, options?: {
        cwd?: string;
        timeoutMs?: number;
        onUnavailable?: "allow" | "block";
        agent?: string;
    }): Promise<m.Verdict>;
    permissions: {
        asks: {
            list(): Promise<{
                items: readonly m.Ask[];
            }>;
        };
    };
    /** The proven engine's address, for the help link of a refusal on its verdict ("" before it answered). */
    readonly engineUrl?: string;
}
export declare class Agent {
    private readonly host;
    readonly name: string;
    readonly label: string;
    readonly onUnavailable: "allow" | "block";
    readonly askTimeoutMs: number;
    constructor(host: AgentHost, name: string, options?: AgentOptions);
    /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
    check(tool: string, args?: Record<string, unknown>, options?: {
        cwd?: string;
        timeoutMs?: number;
    }): Promise<m.Verdict>;
    /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
    guard<A extends unknown[], R>(fn: (...args: A) => R | Promise<R>, options?: {
        tool?: string;
        describe?: (...args: A) => Record<string, unknown>;
    }): (...args: A) => Promise<R>;
    private admit;
    private answeredYes;
}
