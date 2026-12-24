/**
 * macOS: who listens on a port and when it started, asked of the hook runner's own lookup — one lookup, not a second
 * one in TypeScript (Node can not call libproc). Node only.
 *
 *   listenerOf(9700, home)   // -> { pid: 4242, start: 1766400000 } | null
 *
 * It runs `<home>/agent-hooks/dashboard_lookup.py` (agent_hooks/protect/platform/macos.py, copied beside the runner)
 * with the interpreter Blackbox recorded for the hooks (`<home>/agent-hooks/judge-here.json`), isolated (-I -S), with
 * no environment of ours. Never `/usr/bin/python3`: on a Mac without the developer tools that one opens an install
 * dialog. null means could not tell (no answer in time, or an answer that is not the shape): the caller trusts
 * nothing. `lookupInstalled(home)` says whether there is a lookup to ask at all (see `proveListener`).
 *
 * WHY only files this user or root owns and nobody else can write (the security review's AV1): the lookup is a program
 * this process runs, chosen by files on disk; if another user could change the folder, the script, the record naming
 * the interpreter or the interpreter itself (its target, through a venv's link), they could make the proof say what
 * they like. Such a lookup is not run, and the proof can not tell. The same holds for every folder ABOVE them (a
 * folder others can write lets them swap what is inside), for a venv's `pyvenv.cfg` (`-I -S` does not stop Python
 * reading it), and for the interpreter's binary itself: it must hash as the install recorded it
 * (`interpreter_hashes`, the hook runner's own record). A root-owned sticky folder (`/tmp`) is the one shared folder
 * allowed above them: nobody else can replace what is in it. The Python client's `platform/macos.py` alike.
 */
/** How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start). */
export declare const LOOKUP_TIMEOUT_MS = 2000;
/** Whether this home has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
 * user or root can change (module doc). */
export declare function lookupInstalled(home: string): boolean;
export declare function listenerOf(port: number, home: string): {
    pid: number;
    start: number;
} | null;
