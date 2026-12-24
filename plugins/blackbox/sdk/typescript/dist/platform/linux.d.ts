/**
 * Who listens on a loopback TCP port, on Linux — the TypeScript twin of the hook runner's lookup
 * (`agent_hooks/protect/platform/linux.py`), for an agent connection that holds no key to prove the engine with.
 *
 *   listeningOwner(9700)        // -> the pid of the one process listening on 127.0.0.1/::1/any:9700, or null
 *   startedAt(pid)              // -> when it started (unix seconds), or null
 *
 * How: the LISTEN rows of `/proc/net/tcp` and `/proc/net/tcp6` (state 0A) on that port give each socket's inode; the
 * owner is the process whose `/proc/<pid>/fd` holds `socket:[inode]`, among this user's processes (no one else's
 * descriptors are readable), at most MAX_PROCESSES of them. WHY not netlink like the runner: Node has no NETLINK socket;
 * the /proc tables grow with every connection, so only LISTEN rows are kept and the reads are bounded.
 * null means COULD NOT TELL, never "nobody": no listener, two owners, another user's listener, a cut read.
 */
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
