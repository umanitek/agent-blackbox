/**
 * macOS: who listens on a port and when it started, asked of the hook runner's own lookup — one lookup, not a second
 * one in TypeScript (Node can not call libproc). Node only.
 *
 *   listenerOf(9700, home)   // -> { pid: 4242, start: 1766400000 } | null
 *
 * The lookup is `agent_hooks/protect/platform/macos.py`, copied beside the runner, run as `platform/runner_lookup.ts`
 * runs it (the interpreter the install recorded, only files this user or root can change). null means could not tell
 * (no answer in time, or an answer that is not the shape): the caller trusts nothing. `lookupInstalled(home)` says
 * whether there is a lookup to ask at all (see `proveListener`).
 */

import { type Ask, lookupInstalled, runLookup } from "./runner_lookup.ts";

export { lookupInstalled };

/** *ask*: how the lookup is run (`listener.ts` hands in an answer it already waited for). */
export function listenerOf(port: number, home: string, ask: Ask = runLookup): { pid: number; start: number } | null {
  const answer = ask(home, [String(port)]) as { pid?: unknown; start?: unknown } | null;
  return Number.isInteger(answer?.pid) && Number.isInteger(answer?.start)
    ? { pid: answer!.pid as number, start: answer!.start as number } : null;
}
