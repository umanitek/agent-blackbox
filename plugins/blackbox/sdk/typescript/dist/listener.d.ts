/**
 * Whether what listens on the engine's port is the engine (the listener proof, for an agent connection: it holds no key,
 * so it can not ask for the signed nonce an owner connection checks). Node only.
 *
 *   proveListener(9700, home)   // -> "proven" | "not-ours" | "could-not-tell" | "unchecked"
 *   await proveListenerInTime(9700, 5000, home)   // the same without blocking, or "timed-out": ask again, or refuse
 *
 * "proven": the one process listening on the port is the one the engine recorded in its home (`engine.json`: its pid),
 * and it started no later than the record was written (a reused pid never passes). "not-ours": another process holds
 * the port. "could-not-tell": no record, no listener found, two owners, another user's listener, or on macOS no lookup to
 * ask in that home. "unchecked": only on an OS with no lookup at all (Windows). WHY a Mac with no lookup can not tell,
 * never "unchecked" (security finding U4): the lookup lives in Blackbox's home, and a proof that turned "unchecked"
 * when it was missing was trusted by its callers, so its absence downgraded the proof to none. The OS code is in
 * `platform/`: Linux reads /proc; macOS asks the hook runner's own lookup (`platform/macos.ts`). The Python client's
 * `blackbox.prove_listener` answers alike (the conformance suite's `listener_proof`).
 */
/**
 * Loads the OS code for *platform* (a `process.platform` value; this machine's by default). Nothing for an OS with none
 * (Windows), and nothing when this copy does not hold it. `connect()` awaits this machine's, and so does the OpenClaw
 * plugin before its first proof. The load also starts when this module loads, without waiting for it. A proof whose
 * code is not loaded yet answers "could-not-tell" (`proveListener`), so a caller that proves right after importing the
 * module awaits this first. A test that proves as another OS awaits that OS's.
 *
 * WHY loaded by name and never imported at the top: an install copies only its own OS's files (the plugin's
 * `kernel.os_layout`), so a static import of another OS's file breaks the whole client on every install. WHY never
 * awaited at the module's top level: a TypeScript plugin host may load the OpenClaw bundle with jiti's synchronous
 * require, where a top-level await is a syntax error and the whole plugin would fail to load. The Python client's twin
 * is `platform.for_platform`.
 */
export declare function loadPlatformCode(platform?: string): Promise<void>;
export type ListenerProof = "proven" | "not-ours" | "could-not-tell" | "unchecked";
/** How long a macOS proof is kept (each one starts a Python process, ~50 ms): re-proved after it, or sooner when the
 * record names another listener or that process is gone. A failed proof is never kept. */
export declare const PROOF_TTL_MS = 30000;
/**
 * Whether the process listening on *port* is the engine recorded in *home* (module doc). Synchronous: the OS code it
 * asks must already be loaded. `connect()` loads it, or await `loadPlatformCode()` first; until then the answer is
 * "could-not-tell".
 * *host*: the address this program connects to the engine on (the client's own, 127.0.0.1): on Linux a dashboard
 * proved by its recorded socket marks must be reached there.
 */
export declare function proveListener(port: number, home?: string | null, platform?: string, env?: NodeJS.ProcessEnv, root?: string, now?: () => number, host?: string): ListenerProof;
/**
 * `proveListener` for a caller that must not freeze and can wait up to *timeoutMs* (the OpenClaw plugin, inside the
 * agents' own process): the OS lookup runs without blocking, and one that did not answer in time is "timed-out".
 * "timed-out" says nothing about the listener. Never read it as "could-not-tell" and go on without Blackbox: ask again,
 * or refuse what you were about to do. The OS code is loaded first, as `loadPlatformCode()` does.
 */
export declare function proveListenerInTime(port: number, timeoutMs: number, home?: string | null, platform?: string, env?: NodeJS.ProcessEnv, host?: string): Promise<ListenerProof | "timed-out">;
