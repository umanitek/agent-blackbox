/**
 * The hook runner's own lookup, run from TypeScript: `<home>/agent-hooks/dashboard_lookup.py` (the runner's
 * `agent_hooks/protect/platform/<os>.py`, copied beside it) with the interpreter Blackbox recorded for the hooks
 * (`<home>/agent-hooks/judge-here.json`), isolated (-I -S), with no environment of ours. For what Node can not ask
 * itself: libproc on macOS (`platform/macos.ts`), the kernel's socket table on Linux (`platform/linux.ts`). Node only.
 *
 *   lookupInstalled(home)               // -> whether there is a lookup to ask at all
 *   runLookup(home, ["9700"])           // -> its answer (the last JSON line it printed), null when it could not tell
 *   await runLookupInTime(home, ["9700"], 5000)   // the same without blocking; TIMED_OUT when none answered by then
 *   await askRunner(home, "verdict_here.py", ["…"], "{…}", 6500)   // another of the runner's files, given its input
 *
 * Never `/usr/bin/python3`: on a Mac without the developer tools that one opens an install dialog. null means could
 * not tell (no lookup, no answer in time, or an answer that is not JSON): the caller trusts nothing.
 * WHY only files this user or root owns and nobody else can write (the security review's AV1): the lookup is a program
 * this process runs, chosen by files on disk; if another user could change the folder, the script, the record naming
 * the interpreter or the interpreter itself (its target, through a venv's link), they could make the proof say what
 * they like. Such a lookup is not run, and the proof can not tell. The same holds for every folder ABOVE them (a
 * folder others can write lets them swap what is inside), for a venv's `pyvenv.cfg` (`-I -S` does not stop Python
 * reading it), and for the interpreter's binary itself: it must hash as the install recorded it
 * (`interpreter_hashes`, the hook runner's own record). A root-owned sticky folder (`/tmp`) is the one shared folder
 * allowed above them: nobody else can replace what is in it. A group write counts as nobody else's only when the group
 * is this user's own private group, as Ubuntu's umask 002 leaves the person's folders (`owner_group.ts`). The Python
 * client's `platform/macos.py` alike.
 */
import { type AccountLookups } from "./owner_group.ts";
/** How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start). */
export declare const LOOKUP_TIMEOUT_MS = 2000;
/** `runLookupInTime`'s answer when no lookup answered in time: the computer is busy, which says nothing about the port. */
export declare const TIMED_OUT: unique symbol;
/** How a lookup is asked: `runLookup`'s shape. */
export type Ask = (home: string, args: string[]) => unknown;
/** Whether this home has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
 * user or root can change (module doc). */
export declare function lookupInstalled(home: string, files?: AccountLookups): boolean;
/** The lookup's answer for *args*: the last line it printed, parsed as JSON; null when it is not installed as
 * :func:`lookupInstalled` requires, did not answer in time, or printed no JSON. */
export declare function runLookup(home: string, args: string[]): unknown;
/**
 * `runLookup` for a caller that must stay responsive and has *timeoutMs* to spend: the event loop keeps running, and an
 * answer that did not come in time is `TIMED_OUT`, never null. WHY told apart: null is the lookup's own "could not
 * tell"; a caller that read a busy computer as that skipped Blackbox.
 * A lookup still silent after `LOOKUP_TIMEOUT_MS` may be slow or stuck, so a second one is started BESIDE it and the
 * first to answer counts: ending the slow one to start over would throw away the time it had already waited. One that
 * fails (null) decides only when no other is still running: the other may yet answer, or run out of time.
 */
export declare function runLookupInTime(home: string, args: string[], timeoutMs: number): Promise<unknown>;
/**
 * Runs *file*, one of the hook runner's own files in this home, on *input* and gives back all it printed; `TIMED_OUT`
 * when it had not ended within *timeoutMs* (it is then killed), null when it is not installed as `lookupInstalled`
 * requires or could not be started. The event loop keeps running. An early end is not told apart: read what it printed.
 * WHY this process's own environment and folder, where a lookup gets none: the file judges what THIS process is about
 * to do, and a hooked agent's runner has the agent's too (`$VARIABLES` in a command, a relative path).
 */
export declare function askRunner(home: string, file: string, args: string[], input: string, timeoutMs: number): Promise<string | typeof TIMED_OUT | null>;
