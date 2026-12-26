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
import * as fs from "node:fs";
import * as path from "node:path";
import { debuglog } from "node:util";
import * as discovery from "./discovery.js";
import { TIMED_OUT, runLookup, runLookupInTime } from "./platform/runner_lookup.js";
/** The OS code loaded so far, by `process.platform` value (`loadPlatformCode`). */
const osCode = {};
const debug = debuglog("blackbox");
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
export async function loadPlatformCode(platform = process.platform) {
    try {
        if (platform === "linux")
            osCode.linux ??= await import("./platform/linux.js");
        else if (platform === "darwin")
            osCode.darwin ??= await import("./platform/macos.js");
    }
    catch (error) {
        // Not in this copy (another OS's code): its proofs can not tell. Any other failure (an error in this OS's own
        // file) fails safe too, its proofs can not tell, and is logged so it is seen (NODE_DEBUG=blackbox).
        const code = error?.code;
        if (code !== "ERR_MODULE_NOT_FOUND")
            debug("listener: %s's OS code failed to load: %s", platform, error);
    }
}
void loadPlatformCode(); // started now, never awaited here (see above)
/** How much later than its record the listener may have started (the record is written right after the bind). */
const RECORDED_SLACK_SECONDS = 2;
/** Where the client connects to the engine (its transport's host): the default *host* of a proof. */
const LOOPBACK = "127.0.0.1";
/** The loopback a client reaches a listener bound to every address through (the hook runner's `identity._ANY`). */
const ANY = { "0.0.0.0": "127.0.0.1", "::": "::1" };
/** How long a macOS proof is kept (each one starts a Python process, ~50 ms): re-proved after it, or sooner when the
 * record names another listener or that process is gone. A failed proof is never kept. */
export const PROOF_TTL_MS = 30_000;
const kept = new Map();
/** The dashboard's own record of its process, beside the hook runner (`dashboard.command.DASHBOARD_RECORD_FILE`). */
const DASHBOARD_RECORD = "dashboard.json";
/** Whether *pid* is a running process of this user (signal 0: nothing is sent). */
function alive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    }
    catch {
        return false;
    }
}
function homesFor(home, env) {
    return home ? [home] : [discovery.homeFrom(undefined, env), ...discovery.expectedHomes(env)].filter((each) => !!each);
}
/** The recorded sockets' `Where`; null when any mark lacks its address or reuse_port (an older record: the exact-set
 * rule decides). */
function whereOf(marks) {
    if (!Array.isArray(marks) || marks.length === 0)
        return null;
    if (!marks.every((mark) => typeof mark?.address === "string" && mark !== null && "reuse_port" in mark))
        return null;
    return { addresses: new Set(marks.map((mark) => mark.address)), reusePort: marks.some((mark) => !!mark.reuse_port) };
}
/** The recorded `[{inode, cookie}, ...]` as `inode:cookie` keys; null when there are none or one is not that shape
 * (no marks to prove by: the pid path decides, as the hook runner does). WHY safe integers only: a cookie is 64 bits
 * and JSON.parse rounds past 2^53, so two cookies could read as one; such a record is not proved by its marks. */
function listenersOf(marks) {
    if (!Array.isArray(marks) || marks.length === 0)
        return null;
    const keys = new Set();
    for (const mark of marks) {
        if (!Number.isSafeInteger(mark?.inode) || !Number.isSafeInteger(mark?.cookie))
            return null;
        keys.add(`${mark.inode}:${mark.cookie}`);
    }
    return keys.size === marks.length ? keys : null;
}
function dashboardRecord(home, port) {
    try {
        const row = JSON.parse(fs.readFileSync(path.join(home, "agent-hooks", DASHBOARD_RECORD), "utf8").slice(0, 4096));
        if (row?.port !== port || !Number.isInteger(row?.pid))
            return null;
        return { home, pid: row.pid, engineStart: null, dashboardStart: Number.isInteger(row.start) ? row.start : null,
            listeners: listenersOf(row.listeners), where: whereOf(row.listeners) };
    }
    catch {
        return null;
    }
}
/** The record for *port*: in *home* when given, else in the homes the SDK's discovery expects (`BLACKBOX_HOME`, then
 * `<HERMES_HOME>/blackbox`, a profile's folded to its root's) — an engine record first in every home, then a dashboard record. */
function recordFor(port, home, env) {
    const homes = homesFor(home, env);
    for (const candidate of homes) {
        try {
            const record = discovery.readRecord(candidate);
            if (record.port !== port)
                continue;
            // The marks of the engine's own dashboard record only: the same home, port and pid (the one process writes both,
            // its dashboard record first, once it holds the port).
            const dashboard = dashboardRecord(candidate, port);
            const own = dashboard !== null && dashboard.pid === record.pid;
            return { home: candidate, pid: record.pid, engineStart: record.startedAt, dashboardStart: null,
                listeners: own ? dashboard.listeners : null, where: own ? dashboard.where : null };
        }
        catch {
            // no engine recorded there
        }
    }
    for (const candidate of homes) {
        const found = dashboardRecord(candidate, port);
        if (found !== null)
            return found;
    }
    return null;
}
/** The listener's start held to its record: *unixStart* in unix seconds, *osStart* in this OS's own units. */
function startHolds(record, unixStart, osStart) {
    if (record.engineStart !== null) {
        if (unixStart === null)
            return "could-not-tell";
        return unixStart <= record.engineStart + RECORDED_SLACK_SECONDS ? "proven" : "not-ours";
    }
    if (record.dashboardStart === null)
        return "proven"; // a record with no start (1.9.x on macOS): its pid, as the hook runner
    return osStart === record.dashboardStart ? "proven" : "not-ours"; // unreadable or another start: reused, as the runner
}
function proveOnMac(port, record, now, ask) {
    const mac = osCode.darwin;
    if (mac === undefined)
        return "could-not-tell"; // its code is not loaded (loadPlatformCode): no proof
    if (!mac.lookupInstalled(record.home))
        return "could-not-tell"; // the engine's own home has no lookup to ask
    // WHY kept, and keyed so: while the recorded listener runs it holds the port, so nothing else can take it; a new
    // record (another pid or start), the process gone or 30 s passed each prove it again.
    const key = `${record.home}\0${port}`;
    const start = record.engineStart ?? record.dashboardStart;
    const last = kept.get(key);
    if (last && last.pid === record.pid && last.start === start && now() - last.at < PROOF_TTL_MS && alive(record.pid)) {
        return "proven";
    }
    kept.delete(key);
    const found = mac.listenerOf(port, record.home, ask);
    if (found === null)
        return "could-not-tell";
    if (found.pid !== record.pid)
        return "not-ours";
    const proof = startHolds(record, found.start, found.start); // macOS: the lookup's start is unix seconds, the OS's own unit
    if (proof === "proven")
        kept.set(key, { pid: record.pid, start, at: now() });
    return proof;
}
/** Whether a connection to *host* lands on a recorded socket: *host* is one of their addresses, or the loopback of a
 * recorded every-address socket; never a name to look up (`localhost` may resolve to `::1` first). */
function reachesRecorded(host, where) {
    return where.addresses.has(host) || [...where.addresses].some((address) => ANY[address] === host);
}
/**
 * The proof by the dashboard's recorded socket marks, the hook runner's rule (its `identity._by_marks`), from the
 * kernel's LISTEN sockets on the port (*seen*: `[inode, cookie, uid]`, through the runner's lookup). WHY: the dashboard
 * makes itself undumpable, so no reader of descriptors can name its pid on Linux; a socket's cookie is the kernel's,
 * unique for the whole boot, and its uid is who made it.
 *
 * With the record's addresses (`Where`) and no SO_REUSEPORT on its sockets: every recorded socket is there with its
 * cookie and this user's uid, and *host* (where this client connects) is a recorded address. Another listener
 * elsewhere (a stranger's `::1` beside the dashboard's `127.0.0.1`) does not unprove it: this client never talks to
 * it, and the kernel refuses a second listener on a recorded address and port without SO_REUSEPORT. With SO_REUSEPORT,
 * or a record without addresses: every listener on the port is exactly a recorded one, all this user's. No listener,
 * or the kernel not asked: "could-not-tell". The Python client's `_by_marks`.
 */
function byMarks(record, seen, host) {
    if (seen === null || seen.length === 0)
        return "could-not-tell";
    const recorded = record.listeners ?? new Set();
    const uid = process.getuid?.();
    const key = ([inode, cookie]) => `${inode}:${cookie}`;
    if (record.where !== null && !record.where.reusePort) {
        const mine = new Set(seen.filter(([, , owner]) => owner === uid).map(key));
        return [...recorded].every((each) => mine.has(each)) && reachesRecorded(host, record.where) ? "proven" : "not-ours";
    }
    const keys = new Set(seen.map(key));
    const same = keys.size === recorded.size && [...keys].every((each) => recorded.has(each));
    return same && seen.every(([, , owner]) => owner === uid) ? "proven" : "not-ours";
}
function proveOnLinux(port, record, host, root, ask) {
    const linux = osCode.linux;
    if (linux === undefined)
        return "could-not-tell"; // its code is not loaded (loadPlatformCode): no proof
    if (record.listeners !== null)
        return byMarks(record, linux.listeningMarks(port, record.home, ask), host);
    const owner = linux.listeningOwner(port, root);
    if (owner === null)
        return "could-not-tell";
    if (owner !== record.pid)
        return "not-ours";
    return startHolds(record, linux.startedAt(owner, root), linux.startTicks(owner, root));
}
/**
 * Whether the process listening on *port* is the engine recorded in *home* (module doc). Synchronous: the OS code it
 * asks must already be loaded. `connect()` loads it, or await `loadPlatformCode()` first; until then the answer is
 * "could-not-tell".
 * *host*: the address this program connects to the engine on (the client's own, 127.0.0.1): on Linux a dashboard
 * proved by its recorded socket marks must be reached there.
 */
export function proveListener(port, home = null, platform = process.platform, env = process.env, root, now = Date.now, host = LOOPBACK) {
    return prove(runLookup, port, home, platform, env, root, now, host);
}
function prove(ask, port, home, platform, env, root, now, host) {
    if (platform !== "linux" && platform !== "darwin")
        return "unchecked";
    const record = recordFor(port, home, env);
    if (record === null)
        return "could-not-tell";
    return platform === "darwin" ? proveOnMac(port, record, now, ask) : proveOnLinux(port, record, host, root, ask);
}
/**
 * `proveListener` for a caller that must not freeze and can wait up to *timeoutMs* (the OpenClaw plugin, inside the
 * agents' own process): the OS lookup runs without blocking, and one that did not answer in time is "timed-out".
 * "timed-out" says nothing about the listener. Never read it as "could-not-tell" and go on without Blackbox: ask again,
 * or refuse what you were about to do. The OS code is loaded first, as `loadPlatformCode()` does.
 */
export async function proveListenerInTime(port, timeoutMs, home = null, platform = process.platform, env = process.env, host = LOOPBACK) {
    await loadPlatformCode(platform);
    // The one set of rules (`prove`) run twice: first to learn which lookup it asks for, if any (a kept proof asks for
    // none), then with that lookup's answer, waited for in between.
    const wanted = [];
    const without = prove((at, args) => { wanted.push({ home: at, args }); return null; }, port, home, platform, env, undefined, Date.now, host);
    const lookup = wanted[0];
    if (lookup === undefined)
        return without;
    const answer = await runLookupInTime(lookup.home, lookup.args, timeoutMs);
    if (answer === TIMED_OUT)
        return "timed-out";
    // An answer counts only for the home it was asked in: the record may have moved while we waited.
    return prove((at) => (at === lookup.home ? answer : null), port, home, platform, env, undefined, Date.now, host);
}
