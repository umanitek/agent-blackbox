/**
 * Where the engine is: its home folder, its record and the owner key in it (design §3.1, §3.4) — the same
 * rules as the Python client's `discovery`.
 *
 * The home comes from `home`, else `BLACKBOX_HOME`, else the engine on the port is asked and the home it
 * names is believed only when that home's `engine.json` names the same port. A key file other users can
 * read, or not this user's, is never used: the engine writes it 0600.
 */
export declare const RECORD_FILE = "engine.json";
export declare const KEY_FILE = "dashboard-change.key";
export declare const DEFAULT_PORT = 9700;
export interface EngineRecord {
    home: string;
    api: string;
    engineVersion: string;
    port: number;
    pid: number;
    startedAt: number;
    instanceId: string;
}
export declare function homeFrom(explicit: string | undefined, env: NodeJS.ProcessEnv): string | null;
export declare function portFrom(explicit: number | undefined, env: NodeJS.ProcessEnv): number;
export declare function readRecord(home: string): EngineRecord;
/** Whether this system can tell an owner-only key file (POSIX modes and owners). Not on Windows: owner access
 * is then not supported, and the client says so (`ownerUnavailable`). */
export declare const KEY_PERMISSIONS_CHECKABLE: boolean;
export declare const NOT_SUPPORTED: string;
/** The folder a Hermes root keeps its named profiles in: a profile runs with `HERMES_HOME=<root>/profiles/<name>`. */
export declare const PROFILES_FOLDER = "profiles";
/** The homes an owner client believes when it found the engine by asking the port (J14): `<root>/blackbox`, by default
 * `~/.hermes/blackbox`. The root is `HERMES_HOME`, or for a named profile (`HERMES_HOME=<root>/profiles/<name>`) the root
 * it belongs to: every profile shares the root's one engine (as the Python client's `expected_homes`). Any other home
 * could be a program's own home and key; give `home` to use one. */
export declare function expectedHomes(env: NodeJS.ProcessEnv): string[];
/** The owner key in `home`, or "" when there is none this program may use: missing, refused, a link, not a regular
 * file, not this user's, or readable by others. The checks and the read use ONE descriptor (never the path twice). */
export declare function readOwnerKey(home: string): string;
