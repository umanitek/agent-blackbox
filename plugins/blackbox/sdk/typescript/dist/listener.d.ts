/**
 * Whether what listens on the engine's port is the engine (the listener proof, for an agent connection: it holds no key,
 * so it can not ask for the signed nonce an owner connection checks). Node only.
 *
 *   proveListener(9700, home)   // -> "proven" | "not-ours" | "could-not-tell" | "unchecked"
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
export type ListenerProof = "proven" | "not-ours" | "could-not-tell" | "unchecked";
/** How long a macOS proof is kept (each one starts a Python process, ~50 ms): re-proved after it, or sooner when the
 * record names another listener or that process is gone. A failed proof is never kept. */
export declare const PROOF_TTL_MS = 30000;
export declare function proveListener(port: number, home?: string | null, platform?: string, env?: NodeJS.ProcessEnv, root?: string, now?: () => number): ListenerProof;
