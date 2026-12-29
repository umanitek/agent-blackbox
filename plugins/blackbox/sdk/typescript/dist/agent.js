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
import { Blocked } from "./errors.js";
export const NAME = /^[a-z0-9][a-z0-9-]{0,47}$/;
export const PREFIX = "custom:";
/** The tools the engine reads a shell command from (its `shell_shapes.SHELL_TOOLS`; a test keeps the two equal). */
export const SHELL_TOOLS = new Set(["terminal", "shell", "bash", "run_command", "exec", "command",
    "powershell", "pwsh", "powershell.exe", "pwsh.exe"]);
/**
 * What a guarded call is checked as when no `describe` is given. JavaScript can not read a function's argument names,
 * so only these are read for you, each the way the Python client's guard sends it: no argument (`{}`), one plain object
 * (its fields are the arguments), and a shell tool's one string (`{ command }`, what the engine's shell checks read). Any other
 * call throws instead of being checked with arguments the engine does not read (the code-quality review: `{ args }`
 * hid a shell command from every check).
 */
export function describedByDefault(tool) {
    return (...args) => {
        const [only] = args;
        if (args.length === 0)
            return {};
        if (args.length === 1 && only !== null && typeof only === "object" && Object.getPrototypeOf(only) === Object.prototype) {
            return only;
        }
        if (args.length === 1 && typeof only === "string" && SHELL_TOOLS.has(tool.toLowerCase()))
            return { command: only };
        throw new TypeError(`guard("${tool}"): give describe to name this call's arguments; it was not run`);
    };
}
const POLL_MS = 500;
export class Agent {
    host;
    name;
    label;
    onUnavailable;
    askTimeoutMs;
    constructor(host, name, options = {}) {
        this.host = host;
        this.name = name;
        if (typeof name !== "string" || !NAME.test(name)) {
            throw new Error("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'");
        }
        this.label = PREFIX + name;
        this.onUnavailable = options.onUnavailable ?? "allow";
        this.askTimeoutMs = options.askTimeoutMs ?? 0;
    }
    /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
    check(tool, args = {}, options = {}) {
        return this.host.check(tool, args, { ...options, onUnavailable: this.onUnavailable, agent: this.label });
    }
    /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
    guard(fn, options = {}) {
        const tool = options.tool ?? (fn.name || "call");
        const describe = options.describe ?? describedByDefault(tool);
        return async (...args) => {
            await this.admit(await this.check(tool, describe(...args)));
            return fn(...args);
        };
    }
    async admit(verdict) {
        if (verdict.decision === "allow" || verdict.decision === "flag")
            return;
        if (verdict.decision === "ask" && verdict.ask_id && await this.answeredYes(verdict.ask_id))
            return;
        throw new Blocked(verdict.message || verdict.reason || "Blackbox refused this call", verdict, { code: "blocked", baseUrl: this.host.engineUrl });
    }
    async answeredYes(askId) {
        const deadline = Date.now() + this.askTimeoutMs;
        for (;;) {
            const state = (await this.host.permissions.asks.list()).items.find((ask) => ask.id === askId)?.state ?? "";
            if (state === "allowed" || state === "denied" || state === "expired" || Date.now() >= deadline)
                return state === "allowed";
            await new Promise((done) => setTimeout(done, POLL_MS));
        }
    }
}
