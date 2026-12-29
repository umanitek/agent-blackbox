/**
 * Where the engine is: its home folder, its record and the owner key in it (design §3.1, §3.4) — the same
 * rules as the Python client's `discovery`.
 *
 * The home comes from `home`, else `BLACKBOX_HOME`, else the engine on the port is asked and the home it
 * names is believed only when that home's `engine.json` names the same port. A key file other users can
 * read, or not this user's, is never used: the engine writes it 0600.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EngineNotRunning } from "./errors.ts";

export const RECORD_FILE = "engine.json";
export const KEY_FILE = "dashboard-change.key";
export const DEFAULT_PORT = 9700;
const MAX_FILE_BYTES = 4096;

export interface EngineRecord {
  home: string;
  api: string;
  engineVersion: string;
  port: number;
  pid: number;
  startedAt: number;
  instanceId: string;
}

export function homeFrom(explicit: string | undefined, env: NodeJS.ProcessEnv): string | null {
  const chosen = explicit ?? (env.BLACKBOX_HOME ?? "").trim();
  return chosen ? chosen : null;
}

export function portFrom(explicit: number | undefined, env: NodeJS.ProcessEnv): number {
  if (explicit !== undefined) return explicit;
  const named = (env.BLACKBOX_PORT ?? "").trim();
  return /^\d+$/.test(named) ? Number(named) : DEFAULT_PORT;
}

function readSmall(file: string): string {
  const handle = fs.openSync(file, "r");
  try {
    const buffer = Buffer.alloc(MAX_FILE_BYTES);
    const read = fs.readSync(handle, buffer, 0, MAX_FILE_BYTES, 0);
    return buffer.subarray(0, read).toString("utf8").replace(/^\uFEFF/, "");
  } finally { fs.closeSync(handle); }
}

export function readRecord(home: string): EngineRecord {
  try {
    const data = JSON.parse(readSmall(path.join(home, RECORD_FILE)));
    const record: EngineRecord = {
      home, api: String(data.api), engineVersion: String(data.engine_version), port: Number(data.port),
      pid: Number(data.pid), startedAt: Number(data.started_at), instanceId: String(data.instance_id),
    };
    if (!Number.isInteger(record.port) || data.api === undefined || data.instance_id === undefined) throw new Error("not a record");
    return record;
  } catch {
    throw new EngineNotRunning(`no running engine is recorded in ${home}`);
  }
}

/** Whether this system can tell an owner-only key file (POSIX modes and owners). Not on Windows: owner access
 * is then not supported, and the client says so (`ownerUnavailable`). */
export const KEY_PERMISSIONS_CHECKABLE = process.platform !== "win32";
export const NOT_SUPPORTED = "owner access is not supported on this system yet: the key file's owner-only permissions "
  + "can not be checked here; this client holds no secret (agent scope)";

/** The folder a Hermes root keeps its named profiles in: a profile runs with `HERMES_HOME=<root>/profiles/<name>`. */
export const PROFILES_FOLDER = "profiles";

/** The homes an owner client believes when it found the engine by asking the port (J14): `<root>/blackbox`, by default
 * `~/.hermes/blackbox`. The root is `HERMES_HOME`, or for a named profile (`HERMES_HOME=<root>/profiles/<name>`) the root
 * it belongs to: every profile shares the root's one engine (as the Python client's `expected_homes`). Any other home
 * could be a program's own home and key; give `home` to use one. */
export function expectedHomes(env: NodeJS.ProcessEnv): string[] {
  let base = (env.HERMES_HOME ?? "").trim() || path.join(os.homedir(), ".hermes");
  if (path.basename(path.dirname(base)) === PROFILES_FOLDER) base = path.dirname(path.dirname(base));
  return [path.join(base, "blackbox")];
}

/** The owner key in `home`, or "" when there is none this program may use: missing, refused, a link, not a regular
 * file, not this user's, or readable by others. The checks and the read use ONE descriptor (never the path twice). */
export function readOwnerKey(home: string): string {
  if (!KEY_PERMISSIONS_CHECKABLE) return "";
  let descriptor: number;
  try { descriptor = fs.openSync(path.join(home, KEY_FILE), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch { return ""; }
  try {
    const info = fs.fstatSync(descriptor);
    if (!info.isFile() || (info.mode & 0o077) !== 0) return "";
    if (typeof process.getuid === "function" && info.uid !== process.getuid()) return "";
    const buffer = Buffer.alloc(MAX_FILE_BYTES);
    const read = fs.readSync(descriptor, buffer, 0, MAX_FILE_BYTES, 0);
    return buffer.subarray(0, read).toString("utf8").replace(/^\uFEFF/, "").trim();
  } catch {
    return "";
  } finally {
    fs.closeSync(descriptor);
  }
}
