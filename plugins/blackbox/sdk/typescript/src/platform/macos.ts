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

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

/** How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start). */
export const LOOKUP_TIMEOUT_MS = 2000;
const RECORD_FILE = "judge-here.json";
const LOOKUP_FILE = "dashboard_lookup.py";
/** The record's key for the interpreters' SHA-256s (`kernel.agent_hosts.runner_record.HASHES_KEY`). */
const HASHES_KEY = "interpreter_hashes";
/** The most bytes hashed of one binary (a standalone Python is tens of MB). */
const MAX_HASH_BYTES = 256 * 1024 * 1024;
const hashed = new Map<string, { identity: string; digest: string }>();

function readRecord(folder: string): Record<string, unknown> {
  try {
    const record = JSON.parse(fs.readFileSync(path.join(folder, RECORD_FILE), "utf8"));
    return record && typeof record === "object" ? record : {};
  } catch {
    return {};
  }
}

function recordedInterpreter(folder: string): string {
  const listed = readRecord(folder).interpreters;
  return (Array.isArray(listed) ? listed : []).find((each: unknown): each is string => typeof each === "string" && path.isAbsolute(each)) ?? "";
}

function recordedHash(folder: string, interpreter: string): string {
  const found = readRecord(folder)[HASHES_KEY];
  const digest = found && typeof found === "object" ? (found as Record<string, unknown>)[interpreter] : undefined;
  return typeof digest === "string" ? digest : "";
}

/** *interpreter*'s binary hashes as recorded (cached on what a change can not keep: inode, size and times). */
function hashMatches(interpreter: string, want: string): boolean {
  if (!want) return false;
  try {
    const real = fs.realpathSync(interpreter);
    const found = fs.statSync(real, { bigint: true });
    if (Number(found.size) > MAX_HASH_BYTES) return false;
    const identity = `${found.ino}:${found.size}:${found.ctimeNs}:${found.mtimeNs}`;
    const last = hashed.get(real);
    const digest = last?.identity === identity ? last.digest : createHash("sha256").update(fs.readFileSync(real)).digest("hex");
    hashed.set(real, { identity, digest });
    return digest === want;
  } catch {
    return false;
  }
}

/** A folder above a trusted file: this user's or root's and nobody else may write it, or root's sticky one. */
function safeFolder(folder: string): boolean {
  try {
    const found = fs.statSync(folder);
    const owner = found.uid === process.getuid?.() || found.uid === 0;
    return owner && ((found.mode & 0o022) === 0 || (found.uid === 0 && (found.mode & 0o1000) !== 0));
  } catch {
    return false;
  }
}

/** Every folder above *file*, up to the root, is a safe one. */
function chainSafe(file: string): boolean {
  for (let folder = path.dirname(path.resolve(file)); ; folder = path.dirname(folder)) {
    if (!safeFolder(folder)) return false;
    if (path.dirname(folder) === folder) return true;
  }
}

/** Whether *file* is there, a dangling link included (it is still something Python may read). */
function lexists(file: string): boolean {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
  }
}

/** The interpreter, its link's folders and its binary's folders, a venv's pyvenv.cfg, and its binary's hash. */
function interpreterTrusted(interpreter: string, want: string): boolean {
  let real: string;
  try {
    real = fs.realpathSync(interpreter);
  } catch {
    return false;
  }
  const configs = [path.join(path.dirname(interpreter), "pyvenv.cfg"), path.join(path.dirname(path.dirname(interpreter)), "pyvenv.cfg")];
  return onlyOurs(interpreter) && chainSafe(interpreter) && chainSafe(real)
    && configs.every((config) => !lexists(config) || onlyOurs(config)) && hashMatches(interpreter, want);
}

/** Whether *file* (followed through links) belongs to this user or root and no group or other may write it. */
function onlyOurs(file: string): boolean {
  try {
    const found = fs.statSync(file);
    return (found.uid === process.getuid?.() || found.uid === 0) && (found.mode & 0o022) === 0;
  } catch {
    return false;
  }
}

/** Whether this home has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
 * user or root can change (module doc). */
export function lookupInstalled(home: string): boolean {
  const folder = path.join(home, "agent-hooks");
  const interpreter = recordedInterpreter(folder);
  return !!interpreter && fs.existsSync(path.join(folder, LOOKUP_FILE))
    && [folder, path.join(folder, LOOKUP_FILE), path.join(folder, RECORD_FILE)].every(onlyOurs)
    && chainSafe(path.join(folder, LOOKUP_FILE)) && interpreterTrusted(interpreter, recordedHash(folder, interpreter));
}

export function listenerOf(port: number, home: string): { pid: number; start: number } | null {
  const folder = path.join(home, "agent-hooks");
  const interpreter = recordedInterpreter(folder);
  const lookup = path.join(folder, LOOKUP_FILE);
  if (!lookupInstalled(home)) return null;
  try {
    const out = execFileSync(interpreter, ["-I", "-S", lookup, String(port)],
                             { encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"],
                               env: { PATH: "/usr/bin:/bin" } });
    const answer = JSON.parse(out.trim().split("\n").pop() || "{}");
    return Number.isInteger(answer?.pid) && Number.isInteger(answer?.start) ? { pid: answer.pid, start: answer.start } : null;
  } catch {
    return null;
  }
}
