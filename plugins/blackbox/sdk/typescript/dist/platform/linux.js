/**
 * Who listens on a loopback TCP port, on Linux — the TypeScript twin of the hook runner's lookup
 * (`agent_hooks/protect/platform/linux.py`), for an agent connection that holds no key to prove the engine with.
 *
 *   listeningOwner(9700)        // -> the pid of the one process listening on 127.0.0.1/::1/any:9700, or null
 *   startedAt(pid)              // -> when it started (unix seconds), or null
 *   listeningMarks(9700, home)  // -> [inode, cookie, uid] of every listener there, from the kernel; null: not asked
 *
 * How: the LISTEN rows of `/proc/net/tcp` and `/proc/net/tcp6` (state 0A) on that port give each socket's inode; the
 * owner is the process whose `/proc/<pid>/fd` holds `socket:[inode]`, among this user's processes (no one else's
 * descriptors are readable), at most MAX_PROCESSES of them. WHY not netlink like the runner: Node has no NETLINK socket;
 * the /proc tables grow with every connection, so only LISTEN rows are kept and the reads are bounded.
 * null means COULD NOT TELL, never "nobody": no listener, two owners, another user's listener, a cut read.
 *
 * The dashboard makes itself undumpable, so its descriptors can not be read and the pid path can never name it. It
 * records each of its listening sockets' inode and cookie instead (`agent-hooks/dashboard.json`, `listeners`), and
 * `listeningMarks` reads the same marks from the kernel's socket table. Node can not ask netlink, so it asks the hook
 * runner's own Linux lookup (`dashboard_lookup.py --marks <port>`, its `agent_hooks/protect/platform/linux.py`), run as
 * `platform/runner_lookup.ts` runs it: one reader of the kernel's marks, not a second one in TypeScript.
 */
import * as fs from "node:fs";
import { runLookup } from "./runner_lookup.js";
export const PROC_ROOT = "/proc";
/** The most processes looked through, and the most of a /proc/net table read (a busy machine's connections). */
export const MAX_PROCESSES = 4096;
export const MAX_TABLE_BYTES = 8 * 1024 * 1024;
const LISTEN = "0A";
/** A listener bound to loopback, every address, or v4-mapped of either answers on 127.0.0.1 / ::1. */
const LOOPBACK_OR_ANY = new Set(["0100007F", "00000000", "00000000000000000000000001000000", "00000000000000000000000000000000",
    "0000000000000000FFFF00000100007F", "0000000000000000FFFF000000000000"]);
/** The inodes of the LISTEN sockets on *port* in one /proc/net table's text. */
export function listenerInodes(table, port) {
    const inodes = new Set();
    for (const line of table.split("\n").slice(1)) {
        const columns = line.trim().split(/\s+/);
        if (columns.length < 10)
            continue;
        const [address, portHex] = (columns[1] ?? "").split(":");
        if (columns[3] !== LISTEN || parseInt(portHex ?? "", 16) !== port || !LOOPBACK_OR_ANY.has((address ?? "").toUpperCase()))
            continue;
        if (columns[9] && columns[9] !== "0")
            inodes.add(columns[9]);
    }
    return inodes;
}
function readBounded(path) {
    try {
        if (fs.statSync(path).size > MAX_TABLE_BYTES)
            return null; // /proc reports 0; a real cap is the read below
        const text = fs.readFileSync(path, "latin1");
        return text.length > MAX_TABLE_BYTES ? null : text;
    }
    catch {
        return null;
    }
}
export function listeningOwner(port, root = PROC_ROOT) {
    const inodes = new Set();
    for (const table of ["net/tcp", "net/tcp6"]) {
        const text = readBounded(`${root}/${table}`);
        if (text === null)
            return null;
        for (const inode of listenerInodes(text, port))
            inodes.add(inode);
    }
    if (inodes.size === 0)
        return null;
    const wanted = new Set([...inodes].map((inode) => `socket:[${inode}]`));
    const owners = new Set();
    let entries;
    try {
        entries = fs.readdirSync(root).filter((name) => /^\d+$/.test(name)).slice(0, MAX_PROCESSES);
    }
    catch {
        return null;
    }
    for (const pid of entries) {
        let fds;
        try {
            fds = fs.readdirSync(`${root}/${pid}/fd`);
        }
        catch {
            continue; // another user's process, or gone: its descriptors are not ours to read
        }
        for (const fd of fds) {
            try {
                if (wanted.has(fs.readlinkSync(`${root}/${pid}/fd/${fd}`)))
                    owners.add(Number(pid));
            }
            catch {
                // a descriptor closed while we looked
            }
        }
    }
    return owners.size === 1 ? [...owners][0] : null;
}
/** When *pid* started, in clock ticks after boot (`stat` field 22): the value the hook runner compares and the dashboard
 * records (`agent-hooks/dashboard.json`); null when it can not be read. */
export function startTicks(pid, root = PROC_ROOT) {
    try {
        const stat = fs.readFileSync(`${root}/${pid}/stat`, "latin1");
        const ticks = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]);
        return Number.isInteger(ticks) ? ticks : null;
    }
    catch {
        return null;
    }
}
/** When *pid* started (unix seconds): its start in clock ticks after boot (`stat` field 22) and the boot time. */
export function startedAt(pid, root = PROC_ROOT, ticksPerSecond = 100) {
    const ticks = startTicks(pid, root);
    try {
        const boot = Number(/^btime (\d+)$/m.exec(fs.readFileSync(`${root}/stat`, "latin1"))?.[1]);
        return ticks !== null && Number.isFinite(boot) && boot > 0 ? boot + ticks / ticksPerSecond : null;
    }
    catch {
        return null;
    }
}
/** `[inode, cookie, uid]` of every LISTEN socket on TCP *port* bound to loopback or every address, from the hook
 * runner's lookup in *home* (module doc); null when it is not installed as `runner_lookup.ts` requires, or the kernel
 * could not be asked. *ask*: how the lookup is run (`listener.ts` hands in an answer it already waited for). */
export function listeningMarks(port, home, ask = runLookup) {
    const answer = ask(home, ["--marks", String(port)]);
    const marks = answer?.marks;
    if (!Array.isArray(marks))
        return null;
    const whole = marks.every((mark) => Array.isArray(mark) && mark.length === 3 && mark.every((part) => Number.isSafeInteger(part))); // 64-bit cookies: never rounded (listener.ts)
    return whole ? marks : null;
}
