/**
 * Blackbox's verdict on a tool call while its service is not answering: the plugin Blackbox installed, run here in a
 * process of its own, exactly as every hooked agent's runner does (`agent_hooks/protect/asked/verdict_here.py`).
 *
 * WHY: one implementation judges every agent, whether the service answers or not. A second copy of the rules and of the
 * person's settings here would fall behind.
 *
 * Usage:
 *   await localVerdict("/Users/me/.hermes/blackbox", "exec", { command: "ls" }, 6000)
 *     // -> a RemoteVerdict; LATE or UNREAD: refuse the call; null: it could not run, use the plugin's own checks
 */

import { TIMED_OUT, askRunner } from "../../../plugins/blackbox/sdk/typescript/dist/platform/runner_lookup.js";
import { LATE, UNREAD, readVerdict, type RemoteVerdict } from "./verdictClient.js";

/** The runner's file that judges for a runtime that asks, and who asks. */
const VERDICT_FILE = "verdict_here.py";
const AGENT = "openclaw";
/** Its first line, before it reads the call: the plugin is loaded. Anything else: Blackbox itself does not work. */
const READY = "ready";

/** The verdict made here within *timeoutMs*; *home* is Blackbox's data folder. */
export async function localVerdict(home: string, toolName: string, args: unknown,
                                   timeoutMs: number): Promise<RemoteVerdict | typeof LATE | typeof UNREAD | null> {
  if (!home) return null;
  let call: string;
  try {
    call = JSON.stringify({ tool_name: toolName, args });
  } catch {
    return UNREAD;   // nested deeper than this process can write out: never handed to the shallower checks
  }
  const said = await askRunner(home, VERDICT_FILE, [String((Date.now() + timeoutMs) / 1000), AGENT], call, timeoutMs);
  if (said === TIMED_OUT) return LATE;
  if (said === null) return null;
  const [first, second] = said.split("\n");
  if (first !== READY) return null;
  return second ? answered(second) : UNREAD;   // no second line: this call ended the judgement
}

function answered(line: string): RemoteVerdict | typeof UNREAD | null {
  try {
    const answer = JSON.parse(line) as { verdict?: unknown; broken?: unknown };
    if (answer.broken) return null;   // a plain call can not be judged either
    return readVerdict(answer.verdict) ?? UNREAD;
  } catch {
    return UNREAD;
  }
}
