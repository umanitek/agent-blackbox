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

import { type ChildProcess, execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { type AccountLookups, personalGroup, systemLookups } from "./owner_group.ts";

/** How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start). */
export const LOOKUP_TIMEOUT_MS = 2000;
/** `runLookupInTime`'s answer when no lookup answered in time: the computer is busy, which says nothing about the port. */
export const TIMED_OUT = Symbol("timed out");
/** How a lookup is asked: `runLookup`'s shape. */
export type Ask = (home: string, args: string[]) => unknown;
const RECORD_FILE = "judge-here.json";
const LOOKUP_FILE = "dashboard_lookup.py";
/** The lookup's whole environment: none of ours. */
const ENV = { PATH: "/usr/bin:/bin" };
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
function writableOnlyByOwner(found: fs.Stats, files: AccountLookups): boolean {
  if ((found.mode & 0o022) === 0) return true;
  return (found.mode & 0o002) === 0 && found.uid === process.getuid?.() && personalGroup(found.gid, files);
}

/** A folder above a trusted file: this user's or root's and nobody else may write it, or root's sticky one. */
function safeFolder(folder: string, files: AccountLookups): boolean {
  try {
    const found = fs.statSync(folder);
    const owner = found.uid === process.getuid?.() || found.uid === 0;
    return owner && (writableOnlyByOwner(found, files) || (found.uid === 0 && (found.mode & 0o1000) !== 0));
  } catch {
    return false;
  }
}

/** Every folder above *file*, up to the root, is a safe one. */
function chainSafe(file: string, files: AccountLookups): boolean {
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
function interpreterTrusted(interpreter: string, want: string, files: AccountLookups): boolean {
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
function onlyOurs(file: string, files: AccountLookups): boolean {
  try {
    const found = fs.statSync(file);
    return (found.uid === process.getuid?.() || found.uid === 0) && writableOnlyByOwner(found, files);
  } catch {
    return false;
  }
}

/** Whether this home has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
 * user or root can change (module doc). */
export function lookupInstalled(home: string, files: AccountLookups = systemLookups()): boolean {
  return fileInstalled(home, LOOKUP_FILE, files);
}

/** `lookupInstalled` for *file*, any one of the runner's files. */
function fileInstalled(home: string, file: string, files: AccountLookups): boolean {
  const folder = path.join(home, "agent-hooks");
  const interpreter = recordedInterpreter(folder);
  return !!interpreter && fs.existsSync(path.join(folder, file))
    && [folder, path.join(folder, file), path.join(folder, RECORD_FILE)].every((each) => onlyOurs(each, files))
    && chainSafe(path.join(folder, file), files) && interpreterTrusted(interpreter, recordedHash(folder, interpreter), files);
}

/** The lookup's answer for *args*: the last line it printed, parsed as JSON; null when it is not installed as
 * :func:`lookupInstalled` requires, did not answer in time, or printed no JSON. */
export function runLookup(home: string, args: string[]): unknown {
  const folder = path.join(home, "agent-hooks");
  if (!lookupInstalled(home)) return null;
  try {
    return parsed(execFileSync(recordedInterpreter(folder), commandLine(folder, args),
                               { encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"], env: ENV }));
  } catch {
    return null;
  }
}

function commandLine(folder: string, args: string[]): string[] {
  return ["-I", "-S", path.join(folder, LOOKUP_FILE), ...args];
}

/** The last line of what the lookup printed, as JSON; null when it is not. */
function parsed(out: string): unknown {
  try {
    return JSON.parse(out.trim().split("\n").pop() || "null");
  } catch {
    return null;
  }
}

/**
 * `runLookup` for a caller that must stay responsive and has *timeoutMs* to spend: the event loop keeps running, and an
 * answer that did not come in time is `TIMED_OUT`, never null. WHY told apart: null is the lookup's own "could not
 * tell"; a caller that read a busy computer as that skipped Blackbox.
 * A lookup still silent after `LOOKUP_TIMEOUT_MS` may be slow or stuck, so a second one is started BESIDE it and the
 * first to answer counts: ending the slow one to start over would throw away the time it had already waited. One that
 * fails (null) decides only when no other is still running: the other may yet answer, or run out of time.
 */
export function runLookupInTime(home: string, args: string[], timeoutMs: number): Promise<unknown> {
  const folder = path.join(home, "agent-hooks");
  if (!lookupInstalled(home)) return Promise.resolve(null);
  return new Promise((resolve) => {
    const running: ChildProcess[] = [];
    const timers: NodeJS.Timeout[] = [];
    const finish = (answer: unknown): void => {   // the first call decides; a later one changes nothing
      resolve(answer);
      timers.forEach(clearTimeout);
      for (const child of running) child.kill("SIGKILL");
    };
    let waiting = 0;   // lookups started and not ended yet
    const ended = (answer: unknown): void => {
      waiting -= 1;
      if (answer !== null || waiting === 0) finish(answer);
    };
    const start = (): void => {
      waiting += 1;
      try {
        const child = execFile(recordedInterpreter(folder), commandLine(folder, args), { encoding: "utf8", env: ENV },
                               (error, out) => ended(error ? null : parsed(out)));
        child.stdin?.end();
        running.push(child);
      } catch {
        ended(null);
      }
    };
    timers.push(setTimeout(() => finish(TIMED_OUT), timeoutMs));
    if (timeoutMs > LOOKUP_TIMEOUT_MS) timers.push(setTimeout(start, LOOKUP_TIMEOUT_MS));
    start();
  });
}

/** The most `askRunner` reads of an answer: a verdict and its findings. */
const MAX_ANSWER_BYTES = 4 * 1024 * 1024;

/**
 * Runs *file*, one of the hook runner's own files in this home, on *input* and gives back all it printed; `TIMED_OUT`
 * when it had not ended within *timeoutMs* (it is then killed), null when it is not installed as `lookupInstalled`
 * requires or could not be started. The event loop keeps running. An early end is not told apart: read what it printed.
 * WHY this process's own environment and folder, where a lookup gets none: the file judges what THIS process is about
 * to do, and a hooked agent's runner has the agent's too (`$VARIABLES` in a command, a relative path).
 */
export function askRunner(home: string, file: string, args: string[], input: string, timeoutMs: number): Promise<string | typeof TIMED_OUT | null> {
  const folder = path.join(home, "agent-hooks");
  if (timeoutMs <= 0) return Promise.resolve(TIMED_OUT);
  if (!fileInstalled(home, file, systemLookups())) return Promise.resolve(null);
  return new Promise((resolve) => {
    let late = false;
    let timer: NodeJS.Timeout | undefined;
    try {
      const child = execFile(recordedInterpreter(folder), ["-I", "-S", path.join(folder, file), ...args],
                             { encoding: "utf8", maxBuffer: MAX_ANSWER_BYTES, killSignal: "SIGKILL" }, (error, out) => {
        clearTimeout(timer);
        const notStarted = typeof (error as { code?: unknown } | null)?.code === "string" && child.pid === undefined;
        resolve(late ? TIMED_OUT : notStarted ? null : out);
      });
      timer = setTimeout(() => { late = true; child.kill("SIGKILL"); }, timeoutMs);
      child.stdin?.on("error", () => {});   // it ended before it read everything: what it printed says so
      child.stdin?.end(input);
    } catch {
      resolve(null);
    }
  });
}
