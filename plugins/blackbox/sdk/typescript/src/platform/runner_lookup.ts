/**
 * The hook runner's own lookup, run from TypeScript: `<home>/agent-hooks/dashboard_lookup.py` (the runner's
 * `agent_hooks/protect/platform/<os>.py`, copied beside it) with the interpreter Blackbox recorded for the hooks
 * (`<home>/agent-hooks/judge-here.json`), isolated (-I -S), with no environment of ours. For what Node can not ask
 * itself: libproc on macOS (`platform/macos.ts`), the kernel's socket table on Linux (`platform/linux.ts`). Node only.
 *
 *   lookupInstalled(home)               // -> whether there is a lookup to ask at all
 *   runLookup(home, ["9700"])           // -> its answer (the last JSON line it printed), null when it could not tell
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

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { ACCOUNT_FILES, type AccountFiles, type GroupLookup, personalGroup, systemGroup } from "./owner_group.ts";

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

/** Whether only this user (or root) may write what *found* describes: no group or other write, or a group write by
 * this user's own private group on a file of theirs (`owner_group.ts`: Ubuntu's umask 002). */
function writableOnlyByOwner(found: fs.Stats, files: AccountFiles): boolean {
  if ((found.mode & 0o022) === 0) return true;
  return (found.mode & 0o002) === 0 && found.uid === process.getuid?.() && personalGroup(found.gid, files);
}

/** A folder above a trusted file: this user's or root's and nobody else may write it, or root's sticky one. */
function safeFolder(folder: string, files: AccountFiles): boolean {
  try {
    const found = fs.statSync(folder);
    const owner = found.uid === process.getuid?.() || found.uid === 0;
    return owner && (writableOnlyByOwner(found, files) || (found.uid === 0 && (found.mode & 0o1000) !== 0));
  } catch {
    return false;
  }
}

/** Every folder above *file*, up to the root, is a safe one. */
function chainSafe(file: string, files: AccountFiles): boolean {
  for (let folder = path.dirname(path.resolve(file)); ; folder = path.dirname(folder)) {
    if (!safeFolder(folder, files)) return false;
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
function interpreterTrusted(interpreter: string, want: string, files: AccountFiles): boolean {
  let real: string;
  try {
    real = fs.realpathSync(interpreter);
  } catch {
    return false;
  }
  const configs = [path.join(path.dirname(interpreter), "pyvenv.cfg"), path.join(path.dirname(path.dirname(interpreter)), "pyvenv.cfg")];
  return onlyOurs(interpreter, files) && chainSafe(interpreter, files) && chainSafe(real, files)
    && configs.every((config) => !lexists(config) || onlyOurs(config, files)) && hashMatches(interpreter, want);
}

/** Whether *file* (followed through links) belongs to this user or root and no group or other may write it (but this
 * user's own private group: `writableOnlyByOwner`). */
function onlyOurs(file: string, files: AccountFiles): boolean {
  try {
    const found = fs.statSync(file);
    return (found.uid === process.getuid?.() || found.uid === 0) && writableOnlyByOwner(found, files);
  } catch {
    return false;
  }
}

/** *files* whose system group lookup answers each group once for this one proof. WHY: the lookup runs `getent` (a
 * process) and a proof checks every folder above the lookup and its interpreter, most of one group; the answer is
 * kept only while this proof runs, so a later proof asks again. */
function onceEachGroup(files: AccountFiles): AccountFiles {
  const ask = files.lookup ?? systemGroup;
  const answered = new Map<number, ReturnType<GroupLookup>>();
  return { ...files, lookup: (gid: number) => {
    if (!answered.has(gid)) answered.set(gid, ask(gid));
    return answered.get(gid) ?? null;
  } };
}

/** Whether this home has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
 * user or root can change (module doc). */
export function lookupInstalled(home: string, given: AccountFiles = ACCOUNT_FILES): boolean {
  const files = onceEachGroup(given);
  const folder = path.join(home, "agent-hooks");
  const interpreter = recordedInterpreter(folder);
  return !!interpreter && fs.existsSync(path.join(folder, LOOKUP_FILE))
    && [folder, path.join(folder, LOOKUP_FILE), path.join(folder, RECORD_FILE)].every((each) => onlyOurs(each, files))
    && chainSafe(path.join(folder, LOOKUP_FILE), files) && interpreterTrusted(interpreter, recordedHash(folder, interpreter), files);
}

/** The lookup's answer for *args*: the last line it printed, parsed as JSON; null when it is not installed as
 * :func:`lookupInstalled` requires, did not answer in time, or printed no JSON. */
export function runLookup(home: string, args: string[]): unknown {
  const folder = path.join(home, "agent-hooks");
  if (!lookupInstalled(home)) return null;
  try {
    const out = execFileSync(recordedInterpreter(folder), ["-I", "-S", path.join(folder, LOOKUP_FILE), ...args],
                             { encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"],
                               env: { PATH: "/usr/bin:/bin" } });
    return JSON.parse(out.trim().split("\n").pop() || "null");
  } catch {
    return null;
  }
}
