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
import { type Ask } from "./runner_lookup.ts";
export declare const PROC_ROOT = "/proc";
/** The most processes looked through, and the most of a /proc/net table read (a busy machine's connections). */
export declare const MAX_PROCESSES = 4096;
export declare const MAX_TABLE_BYTES: number;
/** The inodes of the LISTEN sockets on *port* in one /proc/net table's text. */
export declare function listenerInodes(table: string, port: number): Set<string>;
export declare function listeningOwner(port: number, root?: string): number | null;
/** When *pid* started, in clock ticks after boot (`stat` field 22): the value the hook runner compares and the dashboard
 * records (`agent-hooks/dashboard.json`); null when it can not be read. */
export declare function startTicks(pid: number, root?: string): number | null;
/** When *pid* started (unix seconds): its start in clock ticks after boot (`stat` field 22) and the boot time. */
export declare function startedAt(pid: number, root?: string, ticksPerSecond?: number): number | null;
/** `[inode, cookie, uid]` of every LISTEN socket on TCP *port* bound to loopback or every address, from the hook
 * runner's lookup in *home* (module doc); null when it is not installed as `runner_lookup.ts` requires, or the kernel
 * could not be asked. *ask*: how the lookup is run (`listener.ts` hands in an answer it already waited for). */
export declare function listeningMarks(port: number, home: string, ask?: Ask): Array<[number, number, number]> | null;
