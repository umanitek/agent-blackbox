/* @umanitek/blackbox-openclaw — built from src/ by `npm run build`; do not edit. source sha256:43ac1e6164405b8684742f80878f8a697750f70ff6d3117137e47c9e504da30c */
var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// ../../plugins/blackbox/sdk/typescript/dist/platform/owner_group.js
import { execFileSync } from "node:child_process";
import * as fs3 from "node:fs";
import * as os3 from "node:os";
function systemGetent(args) {
  const getent = GETENT_PLACES.find((place) => {
    try {
      return fs3.statSync(place).isFile();
    } catch {
      return false;
    }
  });
  if (getent === void 0)
    return null;
  try {
    return execFileSync(getent, args, {
      encoding: "utf8",
      timeout: GETENT_TIMEOUT_MS,
      maxBuffer: MAX_LISTING_BYTES,
      env: {},
      stdio: ["ignore", "pipe", "ignore"]
    });
  } catch {
    return null;
  }
}
function lines(text2) {
  return text2 === null ? null : text2.split("\n").filter((line) => line !== "").map((line) => line.split(":"));
}
function groupsOf(text2) {
  return lines(text2)?.filter((fields2) => fields2.length >= 4 && NUMBER.test(fields2[2])).map((fields2) => ({ name: fields2[0], gid: Number(fields2[2]), members: fields2[3].split(",").filter((member) => member !== "") })) ?? null;
}
function usersOf(text2) {
  return lines(text2)?.filter((fields2) => fields2.length >= 4 && NUMBER.test(fields2[2]) && NUMBER.test(fields2[3])).map((fields2) => ({ name: fields2[0], uid: Number(fields2[2]), gid: Number(fields2[3]) })) ?? null;
}
function lookupsFrom(getent) {
  let groups2;
  let users;
  const asked = /* @__PURE__ */ new Map();
  return {
    groups: () => groups2 === void 0 ? groups2 = groupsOf(getent(["group"])) : groups2,
    users: () => users === void 0 ? users = usersOf(getent(["passwd"])) : users,
    group: (gid) => {
      if (!asked.has(gid)) {
        const found = groupsOf(getent(["group", String(gid)]));
        asked.set(gid, found !== null && found.length === 1 && found[0].gid === gid ? found[0] : null);
      }
      return asked.get(gid) ?? null;
    }
  };
}
function systemLookups() {
  return lookupsFrom(systemGetent);
}
function personalGroup(gid, lookups = systemLookups()) {
  const uid = process.getuid?.();
  if (uid === void 0 || gid !== process.getgid?.())
    return false;
  const me = os3.userInfo().username;
  const groups2 = lookups.groups();
  const listed = groups2?.filter((group) => group.gid === gid) ?? [];
  if (listed.length !== 1 || listed[0].name !== me || listed[0].members.length !== 0)
    return false;
  const primary = lookups.users()?.filter((user) => user.gid === gid) ?? [];
  if (primary.length !== 1 || primary[0].uid !== uid)
    return false;
  const system = lookups.group(gid);
  return system !== null && system.name === me && system.members.length === 0;
}
var GETENT_PLACES, GETENT_TIMEOUT_MS, MAX_LISTING_BYTES, NUMBER;
var init_owner_group = __esm({
  "../../plugins/blackbox/sdk/typescript/dist/platform/owner_group.js"() {
    "use strict";
    GETENT_PLACES = ["/usr/bin/getent", "/bin/getent"];
    GETENT_TIMEOUT_MS = 2e3;
    MAX_LISTING_BYTES = 4 * 1024 * 1024;
    NUMBER = /^[0-9]+$/;
  }
});

// ../../plugins/blackbox/sdk/typescript/dist/platform/runner_lookup.js
import { execFile, execFileSync as execFileSync2 } from "node:child_process";
import { createHash as createHash5 } from "node:crypto";
import * as fs4 from "node:fs";
import * as path3 from "node:path";
function readRecord2(folder) {
  try {
    const record = JSON.parse(fs4.readFileSync(path3.join(folder, RECORD_FILE3), "utf8"));
    return record && typeof record === "object" ? record : {};
  } catch {
    return {};
  }
}
function recordedInterpreter(folder) {
  const listed = readRecord2(folder).interpreters;
  return (Array.isArray(listed) ? listed : []).find((each) => typeof each === "string" && path3.isAbsolute(each)) ?? "";
}
function recordedHash(folder, interpreter) {
  const found = readRecord2(folder)[HASHES_KEY];
  const digest = found && typeof found === "object" ? found[interpreter] : void 0;
  return typeof digest === "string" ? digest : "";
}
function hashMatches(interpreter, want) {
  if (!want)
    return false;
  try {
    const real = fs4.realpathSync(interpreter);
    const found = fs4.statSync(real, { bigint: true });
    if (Number(found.size) > MAX_HASH_BYTES)
      return false;
    const identity = `${found.ino}:${found.size}:${found.ctimeNs}:${found.mtimeNs}`;
    const last = hashed.get(real);
    const digest = last?.identity === identity ? last.digest : createHash5("sha256").update(fs4.readFileSync(real)).digest("hex");
    hashed.set(real, { identity, digest });
    return digest === want;
  } catch {
    return false;
  }
}
function writableOnlyByOwner(found, files) {
  if ((found.mode & 18) === 0)
    return true;
  return (found.mode & 2) === 0 && found.uid === process.getuid?.() && personalGroup(found.gid, files);
}
function safeFolder(folder, files) {
  try {
    const found = fs4.statSync(folder);
    const owner = found.uid === process.getuid?.() || found.uid === 0;
    return owner && (writableOnlyByOwner(found, files) || found.uid === 0 && (found.mode & 512) !== 0);
  } catch {
    return false;
  }
}
function chainSafe(file, files) {
  for (let folder = path3.dirname(path3.resolve(file)); ; folder = path3.dirname(folder)) {
    if (!safeFolder(folder, files))
      return false;
    if (path3.dirname(folder) === folder)
      return true;
  }
}
function lexists(file) {
  try {
    fs4.lstatSync(file);
    return true;
  } catch {
    return false;
  }
}
function interpreterTrusted(interpreter, want, files) {
  let real;
  try {
    real = fs4.realpathSync(interpreter);
  } catch {
    return false;
  }
  const configs = [path3.join(path3.dirname(interpreter), "pyvenv.cfg"), path3.join(path3.dirname(path3.dirname(interpreter)), "pyvenv.cfg")];
  return onlyOurs(interpreter, files) && chainSafe(interpreter, files) && chainSafe(real, files) && configs.every((config) => !lexists(config) || onlyOurs(config, files)) && hashMatches(interpreter, want);
}
function onlyOurs(file, files) {
  try {
    const found = fs4.statSync(file);
    return (found.uid === process.getuid?.() || found.uid === 0) && writableOnlyByOwner(found, files);
  } catch {
    return false;
  }
}
function lookupInstalled(home, files = systemLookups()) {
  return fileInstalled(home, LOOKUP_FILE, files);
}
function fileInstalled(home, file, files) {
  const folder = path3.join(home, "agent-hooks");
  const interpreter = recordedInterpreter(folder);
  return !!interpreter && fs4.existsSync(path3.join(folder, file)) && [folder, path3.join(folder, file), path3.join(folder, RECORD_FILE3)].every((each) => onlyOurs(each, files)) && chainSafe(path3.join(folder, file), files) && interpreterTrusted(interpreter, recordedHash(folder, interpreter), files);
}
function runLookup(home, args) {
  const folder = path3.join(home, "agent-hooks");
  if (!lookupInstalled(home))
    return null;
  try {
    return parsed(execFileSync2(recordedInterpreter(folder), commandLine(folder, args), { encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"], env: ENV }));
  } catch {
    return null;
  }
}
function commandLine(folder, args) {
  return ["-I", "-S", path3.join(folder, LOOKUP_FILE), ...args];
}
function parsed(out) {
  try {
    return JSON.parse(out.trim().split("\n").pop() || "null");
  } catch {
    return null;
  }
}
function runLookupInTime(home, args, timeoutMs) {
  const folder = path3.join(home, "agent-hooks");
  if (!lookupInstalled(home))
    return Promise.resolve(null);
  return new Promise((resolve3) => {
    const running = [];
    const timers = [];
    const finish = (answer) => {
      resolve3(answer);
      timers.forEach(clearTimeout);
      for (const child of running)
        child.kill("SIGKILL");
    };
    let waiting = 0;
    const ended = (answer) => {
      waiting -= 1;
      if (answer !== null || waiting === 0)
        finish(answer);
    };
    const start = () => {
      waiting += 1;
      try {
        const child = execFile(recordedInterpreter(folder), commandLine(folder, args), { encoding: "utf8", env: ENV }, (error, out) => ended(error ? null : parsed(out)));
        child.stdin?.end();
        running.push(child);
      } catch {
        ended(null);
      }
    };
    timers.push(setTimeout(() => finish(TIMED_OUT), timeoutMs));
    if (timeoutMs > LOOKUP_TIMEOUT_MS)
      timers.push(setTimeout(start, LOOKUP_TIMEOUT_MS));
    start();
  });
}
function askRunner(home, file, args, input, timeoutMs) {
  const folder = path3.join(home, "agent-hooks");
  if (timeoutMs <= 0)
    return Promise.resolve(TIMED_OUT);
  if (!fileInstalled(home, file, systemLookups()))
    return Promise.resolve(null);
  return new Promise((resolve3) => {
    let late = false;
    let timer;
    try {
      const child = execFile(recordedInterpreter(folder), ["-I", "-S", path3.join(folder, file), ...args], { encoding: "utf8", maxBuffer: MAX_ANSWER_BYTES, killSignal: "SIGKILL" }, (error, out) => {
        clearTimeout(timer);
        const notStarted = typeof error?.code === "string" && child.pid === void 0;
        resolve3(late ? TIMED_OUT : notStarted ? null : out);
      });
      timer = setTimeout(() => {
        late = true;
        child.kill("SIGKILL");
      }, timeoutMs);
      child.stdin?.on("error", () => {
      });
      child.stdin?.end(input);
    } catch {
      resolve3(null);
    }
  });
}
var LOOKUP_TIMEOUT_MS, TIMED_OUT, RECORD_FILE3, LOOKUP_FILE, ENV, HASHES_KEY, MAX_HASH_BYTES, hashed, MAX_ANSWER_BYTES;
var init_runner_lookup = __esm({
  "../../plugins/blackbox/sdk/typescript/dist/platform/runner_lookup.js"() {
    "use strict";
    init_owner_group();
    LOOKUP_TIMEOUT_MS = 2e3;
    TIMED_OUT = /* @__PURE__ */ Symbol("timed out");
    RECORD_FILE3 = "judge-here.json";
    LOOKUP_FILE = "dashboard_lookup.py";
    ENV = { PATH: "/usr/bin:/bin" };
    HASHES_KEY = "interpreter_hashes";
    MAX_HASH_BYTES = 256 * 1024 * 1024;
    hashed = /* @__PURE__ */ new Map();
    MAX_ANSWER_BYTES = 4 * 1024 * 1024;
  }
});

// ../../plugins/blackbox/sdk/typescript/dist/platform/linux.js
var linux_exports = {};
__export(linux_exports, {
  MAX_PROCESSES: () => MAX_PROCESSES,
  MAX_TABLE_BYTES: () => MAX_TABLE_BYTES,
  PROC_ROOT: () => PROC_ROOT,
  listenerInodes: () => listenerInodes,
  listeningMarks: () => listeningMarks,
  listeningOwner: () => listeningOwner,
  startTicks: () => startTicks,
  startedAt: () => startedAt
});
import * as fs5 from "node:fs";
function listenerInodes(table, port) {
  const inodes = /* @__PURE__ */ new Set();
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
function readBounded(path6) {
  try {
    if (fs5.statSync(path6).size > MAX_TABLE_BYTES)
      return null;
    const text2 = fs5.readFileSync(path6, "latin1");
    return text2.length > MAX_TABLE_BYTES ? null : text2;
  } catch {
    return null;
  }
}
function listeningOwner(port, root = PROC_ROOT) {
  const inodes = /* @__PURE__ */ new Set();
  for (const table of ["net/tcp", "net/tcp6"]) {
    const text2 = readBounded(`${root}/${table}`);
    if (text2 === null)
      return null;
    for (const inode of listenerInodes(text2, port))
      inodes.add(inode);
  }
  if (inodes.size === 0)
    return null;
  const wanted = new Set([...inodes].map((inode) => `socket:[${inode}]`));
  const owners = /* @__PURE__ */ new Set();
  let entries;
  try {
    entries = fs5.readdirSync(root).filter((name) => /^\d+$/.test(name)).slice(0, MAX_PROCESSES);
  } catch {
    return null;
  }
  for (const pid of entries) {
    let fds;
    try {
      fds = fs5.readdirSync(`${root}/${pid}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        if (wanted.has(fs5.readlinkSync(`${root}/${pid}/fd/${fd}`)))
          owners.add(Number(pid));
      } catch {
      }
    }
  }
  return owners.size === 1 ? [...owners][0] : null;
}
function startTicks(pid, root = PROC_ROOT) {
  try {
    const stat = fs5.readFileSync(`${root}/${pid}/stat`, "latin1");
    const ticks = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]);
    return Number.isInteger(ticks) ? ticks : null;
  } catch {
    return null;
  }
}
function startedAt(pid, root = PROC_ROOT, ticksPerSecond = 100) {
  const ticks = startTicks(pid, root);
  try {
    const boot = Number(/^btime (\d+)$/m.exec(fs5.readFileSync(`${root}/stat`, "latin1"))?.[1]);
    return ticks !== null && Number.isFinite(boot) && boot > 0 ? boot + ticks / ticksPerSecond : null;
  } catch {
    return null;
  }
}
function listeningMarks(port, home, ask = runLookup) {
  const answer = ask(home, ["--marks", String(port)]);
  const marks = answer?.marks;
  if (!Array.isArray(marks))
    return null;
  const whole = marks.every((mark) => Array.isArray(mark) && mark.length === 3 && mark.every((part) => Number.isSafeInteger(part)));
  return whole ? marks : null;
}
var PROC_ROOT, MAX_PROCESSES, MAX_TABLE_BYTES, LISTEN, LOOPBACK_OR_ANY;
var init_linux = __esm({
  "../../plugins/blackbox/sdk/typescript/dist/platform/linux.js"() {
    "use strict";
    init_runner_lookup();
    PROC_ROOT = "/proc";
    MAX_PROCESSES = 4096;
    MAX_TABLE_BYTES = 8 * 1024 * 1024;
    LISTEN = "0A";
    LOOPBACK_OR_ANY = /* @__PURE__ */ new Set([
      "0100007F",
      "00000000",
      "00000000000000000000000001000000",
      "00000000000000000000000000000000",
      "0000000000000000FFFF00000100007F",
      "0000000000000000FFFF000000000000"
    ]);
  }
});

// ../../plugins/blackbox/sdk/typescript/dist/platform/macos.js
var macos_exports = {};
__export(macos_exports, {
  listenerOf: () => listenerOf,
  lookupInstalled: () => lookupInstalled
});
function listenerOf(port, home, ask = runLookup) {
  const answer = ask(home, [String(port)]);
  return Number.isInteger(answer?.pid) && Number.isInteger(answer?.start) ? { pid: answer.pid, start: answer.start } : null;
}
var init_macos = __esm({
  "../../plugins/blackbox/sdk/typescript/dist/platform/macos.js"() {
    "use strict";
    init_runner_lookup();
  }
});

// src/consent.ts
import { readFileSync } from "node:fs";
import { join } from "node:path";
var RECORD_FILE = "sharing_consent.json";
function sharingConsentInForce(blackboxHome) {
  let raw;
  try {
    raw = JSON.parse(readFileSync(join(blackboxHome, RECORD_FILE), "utf8"));
  } catch {
    return false;
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const record = raw;
  const text2 = (value) => typeof value === "string" ? value : "";
  return text2(record.accepted_at) !== "" && text2(record.withdrawn_at) === "";
}

// src/membership.ts
var RETRY_MS = 6e5;
var FAILED_RETRY_MS = 6e4;
function includesSharedMemory(reply) {
  const catchup = reply?.catchup;
  if (!catchup || typeof catchup !== "object") return true;
  return (catchup.includeSharedMemory ?? catchup.includeWorkspace) !== false;
}
async function ensureCommunitySubscription(client, graph, state, log, now = Date.now()) {
  if (!graph) return false;
  if (state.confirmedAt !== void 0 && now - state.confirmedAt < RETRY_MS) return true;
  if (state.lastAttemptAt !== void 0 && now - state.lastAttemptAt < FAILED_RETRY_MS) return false;
  state.lastAttemptAt = now;
  try {
    if (state.withSharedMemory) {
      const listed = (await client.contextGraphs()).find((e) => e.id === graph);
      if (listed?.subscribed) {
        state.confirmedAt = now;
        return true;
      }
    }
    const reply = await client.subscribeContextGraph(graph, true);
    if (!includesSharedMemory(reply)) return true;
    state.withSharedMemory = true;
    state.confirmedAt = now;
    return true;
  } catch (err) {
    log(`blackbox: subscribe with shared memory failed (retry in ${FAILED_RETRY_MS / 1e3}s): ${err.message}`);
    return false;
  }
}

// src/reportEvidence.ts
var FETCH_TOOL_PREFIXES = ["web_", "browser_"];
function isFetchTool(toolName) {
  return FETCH_TOOL_PREFIXES.some((p) => (toolName ?? "").startsWith(p));
}
function injectionContext(event, toolName) {
  if (event === "post_tool_call") return isFetchTool(toolName) ? "in-fetched-page" : "in-tool-output";
  if (event === "before_agent_run" || event === "message_received") return "in-user-prompt";
  return void 0;
}
function iocContext(event, toolName) {
  if (event === "post_tool_call") return isFetchTool(toolName) ? "fetched-by-tool" : "in-tool-output";
  if (event === "before_tool_call") return isFetchTool(toolName) ? "fetched-by-tool" : "in-prompt";
  if (event === "before_agent_run" || event === "message_received") return "in-prompt";
  return void 0;
}
function evidenceFor(finding, event, toolName) {
  const f = finding.fields;
  switch (finding.category) {
    case "injection":
      return { context: injectionContext(event, toolName), owasp_category: f.owaspCategory };
    case "escalation":
      return { tool_name: f.toolName, arg_shape: f.argShape };
    case "dependency":
      return {
        ecosystem: f.ecosystem,
        package_name: f.packageName,
        package_version: f.packageVersion,
        advisory_id: f.advisoryId,
        kind: finding.kind ?? f.kind,
        reason: f.reason ?? (f.advisoryId ? `advisory:${f.advisoryId}` : void 0)
      };
    case "fileaccess":
      return { tool_name: f.toolName, file_category: f.fileCategory };
    case "skill":
      return f.artifactHash ? { artifact_hash: f.artifactHash, danger_shape: f.dangerShape } : { registry: f.registry, skill_name: f.skillName, skill_version: f.skillVersion };
    case "ioc":
      return { ioc_type: f.iocType, ioc_context: iocContext(event, toolName) };
    default:
      return {};
  }
}

// src/detection.ts
import { createHash as createHash2 } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// src/shellFiles.ts
var READ_COMMANDS = /* @__PURE__ */ new Set([
  "cat",
  "less",
  "more",
  "head",
  "tail",
  "bat",
  "xxd",
  "hexdump",
  "strings",
  "od",
  "nl",
  "base64",
  "base32",
  "sqlite3",
  "jq",
  "awk",
  "gawk",
  "sed",
  "sort",
  "uniq",
  "wc",
  "cut",
  "paste",
  "rev",
  "tac",
  "column",
  "fold",
  "iconv",
  "diff",
  "cmp",
  "md5",
  "md5sum",
  "shasum",
  "sha1sum",
  "sha256sum",
  "file",
  "zcat",
  "gzcat",
  "bzcat",
  "xzcat",
  "zless",
  "vim",
  "vi",
  "view",
  "nano",
  "emacs",
  "open",
  "xdg-open",
  "code",
  "pbcopy",
  "type",
  "get-content",
  "gc"
]);
var UPLOAD_COMMANDS = /* @__PURE__ */ new Set(["curl", "wget", "http", "https"]);
var UPLOAD_FILE_OPTIONS = /* @__PURE__ */ new Set(["-T", "--upload-file", "--post-file", "--body-file"]);
var ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/;
var PARAMETER = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-=?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g;
var NAMING_COMMANDS = /* @__PURE__ */ new Set(["echo", "printf"]);
var RECURSIVE_COMMANDS = /* @__PURE__ */ new Set([
  "cp",
  "scp",
  "rsync",
  "tar",
  "zip",
  "7z",
  "7za",
  "rar",
  "ditto",
  "mv",
  "gzip",
  "rg",
  "ag",
  "ack",
  "pt",
  "sift",
  "ln",
  "link",
  "copy",
  "xcopy",
  "robocopy",
  "copy-item",
  "cpi",
  "compress-archive",
  "move-item"
]);
var RECURSIVE_WITH_FLAG = {
  grep: ["-r", "-R", "--recursive"],
  egrep: ["-r", "-R"],
  fgrep: ["-r", "-R"],
  ugrep: ["-r", "-R", "--recursive"]
};
var SEPARATORS = /* @__PURE__ */ new Set([";", "&&", "||", "|", "&", ">", ">>", "<", "|&", "(", ")"]);
var COPY_COMMANDS = /* @__PURE__ */ new Set([
  "cp",
  "scp",
  "rsync",
  "mv",
  "ditto",
  "copy",
  "xcopy",
  "robocopy",
  "copy-item",
  "cpi",
  "move-item",
  "ln",
  "link"
]);
var ARCHIVE_FIRST = /* @__PURE__ */ new Set(["zip", "7z", "7za", "rar"]);
var INTERPRETERS = {
  python: ["-c"],
  python3: ["-c"],
  python2: ["-c"],
  py: ["-c"],
  node: ["-e", "--eval", "-p", "--print"],
  nodejs: ["-e", "--eval", "-p", "--print"],
  bun: ["-e", "--eval"],
  deno: ["eval"],
  ruby: ["-e"],
  perl: ["-e", "-E"],
  php: ["-r"],
  osascript: ["-e"]
};
var LITERAL = /(['"`])((?:\\.|(?!\1).){1,1024}?)\1/g;
var WHOLE_FOLDER_CODE = /copytree|make_archive|tarfile|zipfile|os\.walk|\bwalk\(|rglob|glob\(|readdirSync|readdir\(|cpSync|archiver|ZipFile|Dir\.glob|File\.find/;
var HOME_CODE = /homedir\(|expanduser|Path\.home|environ\[.HOME.\]|getenv\(.HOME.\)|env\.HOME|ENV\[.HOME.\]|Dir\.home/;
var HEREDOC = /^[^\n]*?\b(python[23]?|node|ruby|perl|php|bun)\b[^\n]*<<-?\s*(['"]?)(\w+)\2[^\n]*\n([\s\S]*?)\n\s*\3\s*$/gm;
var FIND_EXEC = /* @__PURE__ */ new Set(["-exec", "-execdir", "-ok", "-okdir"]);
var MAX_BRACE_WORDS = 64;
var OPERATOR_CHARS = ";&|<>";
var SUBSHELL_CHARS = "()";
var WHITESPACE = " 	\r\n";
var LINE_END = ";";
var CARRIES_ON = /* @__PURE__ */ new Set(["&&", "||", "|", "|&", "(", ";", "&"]);
var OPEN = "\uE000";
var COMMA = "\uE001";
var CLOSE = "\uE002";
var MARK_OF = { "{": OPEN, ",": COMMA, "}": CLOSE };
var WINDOWS_BEFORE = new RegExp(String.raw`(?:^|[^A-Za-z0-9])[A-Za-z]:(?=\n?$)|%[A-Za-z_][A-Za-z0-9_]*%(?=\n?$)|^\.{1,2}(?=\n?$)|^~(?=\n?$)|^\$HOME(?=\n?$)|^\$env:[A-Za-z_][\p{L}\p{N}_]*(?=\n?$)`, "iu");
var WINDOWS_INSIDE = /(?:^|[^A-Za-z0-9])[A-Za-z]:\\|%[A-Za-z_][A-Za-z0-9_]*%\\|^(?:\.{1,2}|~)\\/;
var WINDOWS_TAIL = 256;
var MAX_SEQUENCE_BODY = 16;
var PLAIN = /[^\s;&|<>()\\'"$`{},]+/y;
var ANSI_C_BODY = /(?:\\[\s\S]|[^'\\])*'/y;
var ANSI_C_ESCAPE = /\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c([\s\S]?)|([\s\S]))/gu;
var ANSI_C_LETTERS = {
  a: "\x07",
  b: "\b",
  e: "\x1B",
  E: "\x1B",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "	",
  v: "\v",
  "\\": "\\",
  "'": "'",
  '"': '"',
  "?": "?"
};
var LONE_SURROGATE = new RegExp("\\p{Cs}", "u");
var UTF8 = new TextEncoder();
function ansiCEnd(text2, start) {
  ANSI_C_BODY.lastIndex = start;
  return ANSI_C_BODY.exec(text2) ? ANSI_C_BODY.lastIndex - 1 : -1;
}
function ansiCDecoded(body) {
  if (LONE_SURROGATE.test(body)) return null;
  const out = [];
  const push = (text2) => {
    for (const byte of UTF8.encode(text2)) out.push(byte);
  };
  let at = 0;
  for (const escape of body.matchAll(ANSI_C_ESCAPE)) {
    push(body.slice(at, escape.index));
    at = escape.index + escape[0].length;
    const [, hexa, small, big, octal, control, other] = escape;
    if (hexa !== void 0 || octal !== void 0) {
      out.push(hexa !== void 0 ? parseInt(hexa, 16) : parseInt(octal, 8) & 255);
    } else if (small !== void 0 || big !== void 0) {
      const point = parseInt(small ?? big, 16);
      if (point >= 55296 && point <= 57343) return null;
      push(point > 1114111 ? escape[0] : String.fromCodePoint(point));
    } else if (control !== void 0) {
      if (!control || control.codePointAt(0) > 127) return null;
      out.push(control === "?" ? 127 : control.toUpperCase().charCodeAt(0) & 31);
    } else {
      push(ANSI_C_LETTERS[other] ?? "\\" + other);
    }
  }
  push(body.slice(at));
  const nul = out.indexOf(0);
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(new Uint8Array(nul < 0 ? out : out.slice(0, nul)));
  } catch {
    return null;
  }
}
var SEQUENCE = /^(-?\d{1,6})\.\.(-?\d{1,6})(?=\n?$)|^([A-Za-z])\.\.([A-Za-z])(?=\n?$)/;
var DOUBLE_QUOTE_ESCAPE = /\\([$`"\\\n])/g;
var Unbalanced = class extends Error {
};
function literalMarks(text2) {
  return text2.replace(/[\ue000-\ue002]/g, (mark) => mark === OPEN ? "{" : mark === COMMA ? "," : "}");
}
function closing(text2, start, openChar, closeChar) {
  let depth = 1;
  let index = start;
  while (index < text2.length) {
    const char = text2[index];
    if (char === "\\") {
      index += 2;
      continue;
    }
    if ((char === "'" || char === '"') && openChar !== "`") {
      const end = char === "'" ? text2.indexOf("'", index + 1) : doubleQuoteEnd(text2, index + 1);
      if (end < 0) throw new Unbalanced(text2);
      index = end + 1;
      continue;
    }
    if (char === closeChar && (openChar !== closeChar || depth === 1)) {
      depth -= 1;
      if (depth === 0) return index + 1;
    } else if (char === openChar) {
      depth += 1;
    }
    index += 1;
  }
  throw new Unbalanced(text2);
}
function doubleQuoteEnd(text2, start) {
  let index = start;
  while (index < text2.length) {
    const char = text2[index];
    if (char === "\\") index += 2;
    else if (char === '"') return index;
    else if (text2.startsWith("$(", index) || text2.startsWith("${", index)) {
      index = closing(text2, index + 2, text2[index + 1], text2[index + 1] === "(" ? ")" : "}");
    } else if (char === "`") index = closing(text2, index + 1, "`", "`");
    else index += 1;
  }
  return -1;
}
var Lexer = class {
  index = 0;
  words = [];
  current = [];
  started = false;
  windows = false;
  /** The last WINDOWS_TAIL characters of the word (marks literal), whether it is longer, and whether a Windows path showed in it. */
  tail = "";
  long = false;
  windowsSeen = false;
  unresolved = false;
  /** A `$'…'` it could not decode (lexer.py `undecodable`): the call is not read (BB-123). */
  undecodable = false;
  text;
  // A plain field, not a constructor parameter property: Node's type stripping (how the parity
  // test loads this file without a build) only accepts syntax it can erase.
  constructor(text2) {
    this.text = text2;
  }
  finish() {
    if (this.started) this.words.push(...expanded(this.current.join(""), this));
    this.current = [];
    this.started = false;
    this.windows = false;
    this.tail = "";
    this.long = false;
    this.windowsSeen = false;
  }
  /** Append `piece` to the word being built, keeping the bounded tail the Windows checks read. */
  add(piece) {
    this.current.push(piece);
    const joined = this.tail + literalMarks(piece);
    if (!this.windowsSeen && piece.includes("\\") && WINDOWS_INSIDE.test(this.anchored(joined))) this.windowsSeen = true;
    this.long = this.long || joined.length > WINDOWS_TAIL;
    this.tail = joined.slice(-WINDOWS_TAIL);
  }
  /** `text` as the checks read it: a word cut to its tail gets a letter in front, so nothing anchors at the cut. */
  anchored(text2) {
    return this.long ? "a" + text2 : text2;
  }
  run() {
    const text2 = this.text;
    const length = text2.length;
    while (this.index < length) {
      const char = text2[this.index];
      if (WHITESPACE.includes(char)) {
        this.finish();
        if (char === "\n") this.endLine();
        this.index += 1;
      } else if (char === "#" && !this.started) {
        const newline = text2.indexOf("\n", this.index);
        this.index = newline < 0 ? length : newline;
      } else if (OPERATOR_CHARS.includes(char) || SUBSHELL_CHARS.includes(char)) {
        this.finish();
        let end = this.index + 1;
        while (OPERATOR_CHARS.includes(char) && end < length && OPERATOR_CHARS.includes(text2[end])) end += 1;
        this.words.push(text2.slice(this.index, end));
        this.index = end;
      } else {
        this.started = true;
        this.wordPart(char);
      }
    }
    this.finish();
    return this.words;
  }
  /** An unquoted line break: a `;` word unless the command carries on (lexer.py `end_line`). */
  endLine() {
    if (this.words.length && !CARRIES_ON.has(this.words[this.words.length - 1])) this.words.push(LINE_END);
  }
  wordPart(char) {
    const text2 = this.text;
    if (char === "\\") {
      this.backslash();
    } else if (char === "'") {
      const end = text2.indexOf("'", this.index + 1);
      if (end < 0) throw new Unbalanced(text2);
      this.add(text2.slice(this.index + 1, end));
      this.index = end + 1;
    } else if (char === '"') {
      this.doubleQuoted();
    } else if (text2.startsWith("$'", this.index)) {
      this.ansiC();
    } else if (text2.startsWith('$"', this.index)) {
      this.index += 1;
      this.doubleQuoted();
    } else if (text2.startsWith("$(", this.index) || text2.startsWith("${", this.index)) {
      const open = text2[this.index + 1];
      const end = closing(text2, this.index + 2, open, open === "(" ? ")" : "}");
      this.add(text2.slice(this.index, end));
      this.index = end;
    } else if (char === "`") {
      const end = closing(text2, this.index + 1, "`", "`");
      this.add(text2.slice(this.index, end));
      this.index = end;
    } else {
      PLAIN.lastIndex = this.index;
      const plain = PLAIN.exec(text2);
      if (plain) {
        this.add(plain[0]);
        this.index = PLAIN.lastIndex;
      } else {
        this.add(MARK_OF[char] ?? char);
        this.index += 1;
      }
    }
  }
  backslash() {
    const text2 = this.text;
    const at = this.index;
    if (this.windows || WINDOWS_BEFORE.test(this.anchored(this.tail))) {
      this.windows = true;
      this.add("\\");
      this.index = at + 1;
    } else if (at + 1 < text2.length) {
      if (text2[at + 1] !== "\n") this.add(text2[at + 1]);
      this.index = at + 2;
    } else {
      this.index = at + 1;
    }
  }
  /** `$'…'` as bash decodes it; one it can not read as text, or that decodes to a brace mark, adds nothing (lexer.py `ansi_c`). */
  ansiC() {
    const end = ansiCEnd(this.text, this.index + 2);
    if (end < 0) throw new Unbalanced(this.text);
    let value = ansiCDecoded(this.text.slice(this.index + 2, end));
    if (value === null || [OPEN, COMMA, CLOSE].some((mark) => value.includes(mark))) {
      this.undecodable = true;
      value = "";
    }
    this.add(value);
    this.index = end + 1;
  }
  doubleQuoted() {
    const text2 = this.text;
    const end = doubleQuoteEnd(text2, this.index + 1);
    if (end < 0) throw new Unbalanced(text2);
    let inner = text2.slice(this.index + 1, end);
    if (this.windowsSeen || inner.includes("\\") && WINDOWS_INSIDE.test(this.anchored(this.tail) + inner)) this.windows = true;
    if (!this.windows) inner = inner.replace(DOUBLE_QUOTE_ESCAPE, (_whole, escaped) => escaped === "\n" ? "" : escaped);
    this.add(inner);
    this.index = end + 1;
  }
};
function expanded(word, lexer) {
  if (!word.includes(OPEN)) return [literalMarks(word)];
  const found = alternatives(word);
  if (found === null) {
    lexer.unresolved = true;
    return [literalMarks(word)];
  }
  return found.map(literalMarks);
}
function groups(word) {
  const found = /* @__PURE__ */ new Map();
  const openMarks = [];
  for (let index = 0; index < word.length; index += 1) {
    const char = word[index];
    if (char === OPEN) openMarks.push([index, []]);
    else if (char === COMMA && openMarks.length) openMarks[openMarks.length - 1][1].push(index);
    else if (char === CLOSE && openMarks.length) {
      const [start, commas] = openMarks.pop();
      found.set(start, [index, commas]);
    }
  }
  return found;
}
function sequence(body) {
  const found = SEQUENCE.exec(body);
  if (!found) return null;
  const numbers = found[1] !== void 0;
  const first = numbers ? Number(found[1]) : found[3].charCodeAt(0);
  const last = numbers ? Number(found[2]) : found[4].charCodeAt(0);
  const step = last >= first ? 1 : -1;
  const out = [];
  for (let value = first; out.length <= MAX_BRACE_WORDS && (step > 0 ? value <= last : value >= last); value += step) {
    out.push(numbers ? String(value) : String.fromCharCode(value));
  }
  return out;
}
function alternatives(word) {
  const closed = groups(word);
  let start = word.indexOf(OPEN);
  while (start >= 0) {
    const group = closed.get(start);
    if (group === void 0) return [word];
    const [end, commas] = group;
    let choices;
    if (commas.length) {
      const cuts = [start, ...commas, end];
      choices = cuts.slice(0, -1).map((cut, at) => word.slice(cut + 1, cuts[at + 1]));
    } else {
      const body = end - start - 1 <= MAX_SEQUENCE_BODY ? word.slice(start + 1, end) : "";
      choices = !body || body.includes(OPEN) ? null : sequence(literalMarks(body));
    }
    if (choices !== null) {
      const out = [];
      const prefix = word.slice(0, start);
      const suffix = word.slice(end + 1);
      for (const choice of choices) {
        const rest = alternatives(choice + suffix);
        if (rest === null || out.length + rest.length > MAX_BRACE_WORDS) return null;
        out.push(...rest.map((each) => prefix + each));
      }
      return out;
    }
    start = word.indexOf(OPEN, start + 1);
  }
  return [word];
}
function splitWords(command) {
  try {
    return new Lexer(command).run();
  } catch (error) {
    if (!(error instanceof Unbalanced)) throw error;
    return plainWords(command);
  }
}
function undecodableQuoting(command) {
  if (!command.includes("$'")) return false;
  const lexer = new Lexer(command);
  try {
    lexer.run();
    return lexer.undecodable;
  } catch (error) {
    if (!(error instanceof Unbalanced)) throw error;
    return true;
  }
}
function plainWords(command) {
  const out = [];
  for (const line of command.split("\n")) {
    const words2 = line.split(/\s+/).filter(Boolean);
    if (words2.length && out.length && !CARRIES_ON.has(out[out.length - 1])) out.push(LINE_END);
    out.push(...words2);
  }
  return out;
}
function baseName(word) {
  return word.slice(word.lastIndexOf("/") + 1).toLowerCase();
}
function looksLikePath(word) {
  return word.includes("/") || word.includes("\\") || /^(?:~|\.|\$HOME|%)/.test(word) || word.includes(".");
}
function isAlpha(word) {
  return new RegExp("^\\p{L}+$", "u").test(word);
}
function segmentEnd(words2, start) {
  let end = start;
  while (end < words2.length && !SEPARATORS.has(words2[end])) end += 1;
  return end;
}
function readsFiles(name) {
  return READ_COMMANDS.has(name) || RECURSIVE_COMMANDS.has(name) || name in RECURSIVE_WITH_FLAG;
}
function isAnchored(path6) {
  return /^(?:\/|~|\$HOME|%)/.test(path6) || /^[A-Za-z]:[\\/]/.test(path6);
}
function withoutDotSlash(path6) {
  return path6.startsWith("./") ? path6.slice(2) : path6;
}
function trimTrailingSlashes(path6) {
  return path6.replace(/\/+$/, "");
}
var TAR_NAMES = /* @__PURE__ */ new Set(["tar", "gtar", "bsdtar"]);
var TAR_VALUED_LETTERS = "fbCTXLNHVgKFI";
var TAR_READ_WORDS = ["--extract", "--get", "--list", "--diff", "--compare"];
function tarArchiveOf(args) {
  const clusters = [];
  args.forEach((word, position) => {
    if (word.startsWith("-") && !word.startsWith("--") && word.length > 1 || position === 0 && isAlpha(word)) {
      clusters.push([position, word.replace(/^-+/, ""), !word.startsWith("-")]);
    }
  });
  const reads = clusters.some(([, letters]) => /[xtd]/.test(letters)) || args.some((word) => {
    if (!word.startsWith("--")) return false;
    const option = word.split("=", 1)[0];
    return option !== "--" && option.length >= 4 && TAR_READ_WORDS.some((full) => full.startsWith(option));
  });
  for (let position = 0; position < args.length; position += 1) {
    const word = args[position];
    const cut = word.indexOf("=");
    const option = cut === -1 ? word : word.slice(0, cut);
    if (option.startsWith("--f") && "--file".startsWith(option) && option.length >= 3) {
      return [cut === -1 ? args[position + 1] ?? "" : word.slice(cut + 1), !reads];
    }
  }
  for (const [position, letters, oldStyle] of clusters) {
    const at = letters.indexOf("f");
    if (at === -1) continue;
    if (!oldStyle && at < letters.length - 1) return [letters.slice(at + 1), !reads];
    const taken = oldStyle ? [...letters.slice(0, at)].filter((letter) => TAR_VALUED_LETTERS.includes(letter)).length : 0;
    return [args[position + 1 + taken] ?? "", !reads];
  }
  return ["", !reads];
}
var GIT_REV_PATH = /^(?![-+])(?![A-Za-z][A-Za-z0-9+.-]*:\/\/)(?:[^\s:@]|@\{)*:(?:[0-3]:)?([^:/\s][^:\s]*)$/;
var GIT_PRINTS = /* @__PURE__ */ new Set(["show", "cat-file", "diff", "difftool", "grep", "archive", "blame", "annotate", "log"]);
var GIT_VALUED_BEFORE = /* @__PURE__ */ new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"]);
function gitHistoryPaths(args) {
  let at = 0;
  while (at < args.length && args[at].startsWith("-")) at += GIT_VALUED_BEFORE.has(args[at]) ? 2 : 1;
  if (at >= args.length || !GIT_PRINTS.has(args[at])) return [];
  return args.slice(at + 1).map((word) => GIT_REV_PATH.exec(word)?.[1]).filter((path6) => Boolean(path6));
}
function destinations(name, args, paths) {
  if (COPY_COMMANDS.has(name)) {
    for (let i = 0; i + 1 < args.length; i += 1) {
      if (args[i] === "-t" || args[i] === "--target-directory") return /* @__PURE__ */ new Set([args[i + 1]]);
    }
    const target = args.find((word) => word.startsWith("--target-directory="));
    if (target) return /* @__PURE__ */ new Set([target.slice(target.indexOf("=") + 1)]);
    return paths.length >= 2 ? /* @__PURE__ */ new Set([paths[paths.length - 1]]) : /* @__PURE__ */ new Set();
  }
  if (name === "tar") {
    const [archive, writes] = tarArchiveOf(args);
    return writes && archive !== "" && archive !== "-" ? /* @__PURE__ */ new Set([archive]) : /* @__PURE__ */ new Set();
  }
  if (ARCHIVE_FIRST.has(name)) {
    if (paths.length === 0) return /* @__PURE__ */ new Set();
    if (args.slice(0, args.indexOf(paths[0])).includes("-")) return /* @__PURE__ */ new Set();
    return /* @__PURE__ */ new Set([paths[0]]);
  }
  if (name === "compress-archive") {
    const position = args.map((word) => word.toLowerCase()).indexOf("-destinationpath");
    if (position !== -1) return position + 1 < args.length ? /* @__PURE__ */ new Set([args[position + 1]]) : /* @__PURE__ */ new Set();
  }
  return /* @__PURE__ */ new Set();
}
function withVariables(words2) {
  const values = /* @__PURE__ */ new Map();
  const value = (whole, braced, operator, fallback, bare) => {
    const name = braced ?? bare ?? "";
    const set = values.get(name);
    if (set !== void 0) return set;
    if (name === "HOME") return "$HOME";
    return operator && ["-", "="].includes(operator.replace(/^:/, "")) ? fallback ?? "" : whole;
  };
  return words2.map((word) => {
    const assignment = ASSIGNMENT.exec(word);
    if (assignment) {
      values.set(assignment[1], assignment[2]);
      return word;
    }
    return word.includes("$") ? word.replace(PARAMETER, value) : word;
  });
}
function redirectedIn(words2, index) {
  if (index + 1 >= words2.length || SEPARATORS.has(words2[index + 1])) return [[], index + 1];
  return [[{ path: words2[index + 1], command: "<", recursive: false, destination: false }], index + 2];
}
function xargsArgs(words2, index, named) {
  const end = segmentEnd(words2, index + 1);
  const command = words2.slice(index + 1, end).find((word) => !word.startsWith("-") && word !== "{}") ?? "";
  const reader = baseName(command);
  if (!readsFiles(reader)) return [[], end];
  const recursive = RECURSIVE_COMMANDS.has(reader);
  return [named.filter(looksLikePath).map((word) => ({ path: word, command: reader, recursive, destination: false })), end];
}
function uploadArgs(name, args) {
  const paths = [];
  args.forEach((word, position) => {
    if (word.startsWith("file://")) paths.push(word.slice("file://".length));
    else if (word.includes("@") && !word.startsWith("-") && (word.startsWith("@") || word.includes("=@"))) paths.push(word.slice(word.indexOf("@") + 1));
    else if (UPLOAD_FILE_OPTIONS.has(word) && position + 1 < args.length) paths.push(args[position + 1]);
    else if (UPLOAD_FILE_OPTIONS.has(word.split("=")[0]) || word.startsWith("-T") && word.length > 2) {
      paths.push(word.includes("=") ? word.slice(word.indexOf("=") + 1) : word.slice(2));
    }
  });
  return paths.filter(Boolean).map((path6) => ({ path: path6, command: name, recursive: false, destination: false }));
}
function commandArgs(name, words2, index, inKnownFolder = false) {
  if (TAR_NAMES.has(name)) name = "tar";
  if (name === "git") {
    const stop = segmentEnd(words2, index + 1);
    return [gitHistoryPaths(words2.slice(index + 1, stop)).map((path6) => ({ path: path6, command: "git", recursive: false, destination: false })), stop];
  }
  if (UPLOAD_COMMANDS.has(name)) {
    const stop = segmentEnd(words2, index + 1);
    return [uploadArgs(name, words2.slice(index + 1, stop)), stop];
  }
  if (name === "dd") {
    const stop = segmentEnd(words2, index + 1);
    const inputs = words2.slice(index + 1, stop).filter((word) => word.startsWith("if=") && word.length > 3);
    return [inputs.map((word) => ({ path: word.slice(3), command: "dd", recursive: false, destination: false })), stop];
  }
  const reads = READ_COMMANDS.has(name);
  let recursive = RECURSIVE_COMMANDS.has(name);
  const flags = RECURSIVE_WITH_FLAG[name];
  if (!(reads || recursive || flags)) return [[], index + 1];
  const end = segmentEnd(words2, index + 1);
  const args = words2.slice(index + 1, end);
  if (flags) {
    recursive = args.some((word) => flags.includes(word) || word.startsWith("-") && !word.startsWith("--") && /[rR]/.test(word));
  }
  const oldStyleTarFlags = name === "tar" && args.length > 0 && isAlpha(args[0]);
  const paths = args.filter((word, position) => !word.startsWith("-") && !(oldStyleTarFlags && position === 0) && (looksLikePath(word) || (RECURSIVE_COMMANDS.has(name) || inKnownFolder) && word !== "{}"));
  const written = destinations(name, args, paths);
  const operands2 = name === "tar" ? tarOperands(args, [...paths, ...[...written].filter((word) => !paths.includes(word))], written) : paths;
  return [operands2.map((word) => ({ path: word, command: name, recursive, destination: written.has(word) })), end];
}
function tarOperands(args, paths, written) {
  let folder = "";
  const skip = /* @__PURE__ */ new Set();
  for (let i = 0; i + 1 < args.length; i++) {
    if (args[i] === "-C" || args[i] === "--directory") {
      folder = args[i + 1];
      skip.add(args[i + 1]);
    }
  }
  const long = args.find((word) => word.startsWith("--directory="));
  if (long) folder = long.split("=", 2)[1] ?? folder;
  const operands2 = paths.filter((word) => !skip.has(word));
  const [archive, writes] = tarArchiveOf(args);
  if (!writes) return operands2.includes(archive) ? [archive] : [];
  if (!folder) return operands2;
  return operands2.map((word) => written.has(word) || isAnchored(word) ? word : folder.replace(/\/+$/, "") + "/" + word);
}
function xargsFeedsAReader(words2, position) {
  if (position >= words2.length || words2[position] !== "|") return false;
  const xargs = position + 1;
  if (xargs >= words2.length || words2[xargs].slice(words2[xargs].lastIndexOf("/") + 1) !== "xargs") return false;
  const command = words2.slice(xargs + 1, segmentEnd(words2, xargs + 1)).find((word) => !word.startsWith("-") && word !== "{}") ?? "";
  return readsFiles(baseName(command));
}
function findArgs(words2, index) {
  let position = index + 1;
  const roots = [];
  while (position < words2.length && !/^[-(!]/.test(words2[position]) && !SEPARATORS.has(words2[position])) {
    roots.push(words2[position]);
    position += 1;
  }
  let feedsAReader = false;
  while (position < words2.length && ([";", "(", ")"].includes(words2[position]) || !SEPARATORS.has(words2[position]))) {
    if (FIND_EXEC.has(words2[position]) && position + 1 < words2.length) {
      feedsAReader = feedsAReader || readsFiles(baseName(words2[position + 1]));
      while (position < words2.length && words2[position] !== ";" && words2[position] !== "+") position += 1;
    } else if (words2[position] === ";") {
      break;
    }
    position += 1;
  }
  feedsAReader = feedsAReader || xargsFeedsAReader(words2, position);
  if (!feedsAReader) return [[], position];
  return [roots.map((root) => ({ path: root, command: "find", recursive: true, destination: false })), position];
}
var HOME_ASKED_SOURCE = String.raw`\b(?:pathlib\.)?Path\.home\(\s*\)|\bos\.path\.expanduser\(\s*['"]~['"]\s*\)` + String.raw`|\bos\.environ\s*\[\s*['"]HOME['"]\s*\]|\bos\.environ\.get\(\s*['"]HOME['"]\s*\)` + String.raw`|\bos\.getenv\(\s*['"]HOME['"]\s*\)|\bprocess\.env\.HOME\b|\bprocess\.env\s*\[\s*['"]HOME['"]\s*\]` + String.raw`|(?:\brequire\(\s*['"](?:node:)?os['"]\s*\)|\b\w+)\.homedir\(\s*\)|\bDir\.home\b(?:\(\s*\))?` + String.raw`|\bENV\s*\[\s*['"]HOME['"]\s*\]|\$ENV\{\s*['"]?HOME['"]?\s*\}`;
var HOME_ASKED = new RegExp(HOME_ASKED_SOURCE, "g");
var TEMPLATE_HOME = new RegExp(String.raw`\$\{\s*(` + HOME_ASKED_SOURCE + String.raw`)\s*\}`, "g");
var ARGV = {
  python: [/\bsys\.argv\s*\[\s*(\d{1,2})\s*\]/g, 1],
  node: [/\bprocess\.argv\s*\[\s*(\d{1,2})\s*\]/g, 1],
  ruby: [/(?<![$\w])ARGV\s*\[\s*(\d{1,2})\s*\]/g, 0],
  perl: [/\$ARGV\s*\[\s*(\d{1,2})\s*\]/g, 0]
};
var LANGUAGE = {
  python: "python",
  python3: "python",
  python2: "python",
  py: "python",
  node: "node",
  nodejs: "node",
  bun: "node",
  deno: "node",
  ruby: "ruby",
  perl: "perl"
};
var JOINED = /(['"`])((?:\\.|(?!\1)[^\\\n]){0,1024})\1\s*([+./])\s*(['"`])((?:\\.|(?!\4)[^\\\n]){0,1024})\4/;
var BRACKETED = /(?<![\w\])\]])\(\s*((['"`])(?:\\.|(?!\2)[^\\\n]){0,1024}\2)\s*\)/;
var MAX_JOINS = 64;
var JOIN_CALL = /(?:\bjoinpath|\bos\.path\.join|\bpath\.join|\bpath\.resolve|\bFile\.join|\bPath)\s*\(([^()]{1,1024})\)/g;
var SLASH_CHAIN = /(?:\)|\w)\s*\/\s*['"][^'"\n]{1,256}['"](?:\s*\/\s*['"][^'"\n]{1,256}['"])*/g;
var JOIN_PART = /['"`]([^'"`\n]{1,256})['"`]/g;
function resolved(interpreter, code, argv = []) {
  let text2 = code.replace(TEMPLATE_HOME, "~").replace(HOME_ASKED, () => JSON.stringify("~"));
  const language = LANGUAGE[interpreter];
  if (language && ARGV[language] && argv.length) {
    const [pattern, first] = ARGV[language];
    text2 = text2.replace(pattern, (whole, index) => {
      const at = Number(index) - first;
      return at >= 0 && at < argv.length ? JSON.stringify(argv[at]) : whole;
    });
  }
  for (let round = 0; round < MAX_JOINS; round += 1) {
    const joined = text2.replace(JOINED, (_whole, _q1, left, operator, _q2, right) => JSON.stringify(operator === "/" ? left.replace(/\/+$/, "") + "/" + right.replace(/^\/+/, "") : left + right)).replace(BRACKETED, (_whole, literal2) => literal2);
    if (joined === text2) break;
    text2 = joined;
  }
  return text2;
}
function trimSlashes(part) {
  return part.replace(/^\/+|\/+$/g, "");
}
function joinedPaths(code) {
  const out = [];
  const matches = [...[...code.matchAll(JOIN_CALL)].map((m) => m[1]), ...[...code.matchAll(SLASH_CHAIN)].map((m) => m[0])];
  for (const piece of matches) {
    const raw = [...piece.matchAll(JOIN_PART)].map((m) => m[1]);
    const parts = raw.map(trimSlashes).filter((part) => part);
    if (parts.length >= 2 && !parts.some((part) => part.includes("://"))) out.push((raw[0].startsWith("/") ? "/" : "") + parts.join("/"));
  }
  return out;
}
function literalsOf(code) {
  return [...[...code.matchAll(LITERAL)].map((match) => match[2]), ...joinedPaths(code)];
}
function pathsInCode(interpreter, code, argv = []) {
  const recursive = WHOLE_FOLDER_CODE.test(code);
  const joinsHome = HOME_CODE.test(code);
  const found = [];
  const written = resolved(interpreter, code, argv);
  const literals = [.../* @__PURE__ */ new Set([...literalsOf(code), ...written !== code ? literalsOf(written) : []])];
  for (const literal2 of literals) {
    if (literal2.includes("://") || !(literal2.includes("/") || literal2.includes("\\") || literal2.startsWith("~"))) continue;
    found.push({ path: literal2, command: interpreter, recursive, destination: false });
    if (joinsHome && !/^[/~$%]/.test(literal2) && !/^[A-Za-z]:/.test(literal2)) {
      found.push({ path: "~/" + withoutDotSlash(literal2), command: interpreter, recursive, destination: false });
    }
  }
  const once = /* @__PURE__ */ new Map();
  for (const arg of found) once.set(`${arg.path}\0${arg.recursive}`, once.get(`${arg.path}\0${arg.recursive}`) ?? arg);
  return [...once.values()];
}
function scriptArgs(name, words2, index) {
  const end = segmentEnd(words2, index + 1);
  const options2 = INTERPRETERS[name];
  const found = [];
  for (let position = index + 1; position < end - 1; position += 1) {
    if (options2.includes(words2[position])) found.push(...pathsInCode(name, words2[position + 1], words2.slice(position + 2, end)));
  }
  return [found, end];
}
function cd(words2, index, folder) {
  const end = segmentEnd(words2, index + 1);
  const targets = words2.slice(index + 1, end).filter((word) => !word.startsWith("-") || word === "-");
  const target = targets[0] ?? "~";
  if (target === "-" || target.startsWith("$") && !target.startsWith("$HOME")) return ["", end];
  if (isAnchored(target)) return [trimTrailingSlashes(target) || "/", end];
  return [folder ? trimTrailingSlashes(folder) + "/" + target : "", end];
}
var HOME_VARIABLE = /^(?:\$HOME(?![A-Za-z0-9_])|\$\{HOME(?::?[-=?][^}]*)?\}|%USERPROFILE%|\$[Ee][Nn][Vv]:(?:[Uu][Ss][Ee][Rr][Pp][Rr][Oo][Ff][Ii][Ll][Ee]|[Hh][Oo][Mm][Ee])(?![A-Za-z0-9_]))/;
function homeAsTilde(path6) {
  return path6.replace(HOME_VARIABLE, "~");
}
function fromFolder(arg, folder) {
  let path6 = arg.path;
  if (folder && !isAnchored(path6)) {
    const relative = withoutDotSlash(path6);
    path6 = relative === "." || relative === "" ? folder : trimTrailingSlashes(folder) + "/" + relative;
  }
  path6 = homeAsTilde(path6);
  return path6 === arg.path ? arg : { ...arg, path: path6 };
}
function shellFileArgs(command) {
  if (!command) return [];
  const words2 = withVariables(splitWords(command));
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  let folder = "";
  let named = [];
  const keep = (found) => {
    for (const each of found) {
      const arg = fromFolder(each, folder);
      const use = JSON.stringify([arg.path, arg.recursive, arg.destination]);
      if (!seen.has(use)) {
        seen.add(use);
        out.push(arg);
      }
    }
  };
  let index = 0;
  while (index < words2.length) {
    const name = baseName(words2[index]);
    let found;
    if (name === "cd" || name === "pushd") {
      [folder, index] = cd(words2, index, folder);
      continue;
    }
    if (name === "find") [found, index] = findArgs(words2, index);
    else if (name in INTERPRETERS) [found, index] = scriptArgs(name, words2, index);
    else if (name === "<") [found, index] = redirectedIn(words2, index);
    else if (NAMING_COMMANDS.has(name)) {
      const end = segmentEnd(words2, index + 1);
      named = words2.slice(index + 1, end);
      found = [];
      index = end;
    } else if (name === "xargs") [found, index] = xargsArgs(words2, index, named);
    else [found, index] = commandArgs(name, words2, index, Boolean(folder));
    keep(found);
  }
  for (const match of command.matchAll(HEREDOC)) keep(pathsInCode(match[1], match[4]));
  return out;
}
var NESTED_SHELLS = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);
var NESTING_DEPTH = 12;
var COMMAND_ENDS = /* @__PURE__ */ new Set([";", "&&", "||", "|", "&"]);
function nestedCode(command) {
  const words2 = splitWords(command);
  const found = [];
  words2.forEach((word, position) => {
    const name = baseName(word);
    if (NESTED_SHELLS.has(name)) {
      for (let offset = position + 1; offset < words2.length - 1; offset += 1) {
        const option = words2[offset];
        if (!option.startsWith("-")) break;
        if (!option.startsWith("--") && option.endsWith("c")) {
          found.push(words2[offset + 1]);
          break;
        }
      }
    } else if (name === "eval") {
      const rest = words2.slice(position + 1);
      const end = rest.findIndex((each) => COMMAND_ENDS.has(each));
      found.push(rest.slice(0, end === -1 ? rest.length : end).join(" "));
    }
  });
  return found.filter((code) => code.trim());
}
function withNestedCommands(command, depth = NESTING_DEPTH) {
  return readNested(command, depth).text;
}
function nestedPastLimit(command, depth = NESTING_DEPTH) {
  return readNested(command, depth).cut;
}
function readNested(command, depth) {
  let cut = false;
  const blocks = [command];
  const seen = new Set(blocks);
  const handedOn = (text2) => [" -c", "c ", "eval"].some((marker2) => text2.includes(marker2)) ? [...new Set(nestedCode(text2))] : [];
  const waiting = depth > 0 ? handedOn(command).reverse().map((code) => [code, 1]) : [];
  for (let next = waiting.pop(); next; next = waiting.pop()) {
    const [code, level] = next;
    if (seen.has(code)) continue;
    seen.add(code);
    blocks.push(code);
    const inner = handedOn(code).filter((each) => !seen.has(each));
    if (level >= depth) {
      cut = cut || inner.length > 0;
      continue;
    }
    waiting.push(...inner.reverse().map((each) => [each, level + 1]));
  }
  return { text: blocks.length > 1 ? [...new Set(blocks.join("\n").split("\n"))].join("\n") : command, cut };
}
function codeFileArgs(code, language = "python") {
  return pathsInCode(language, code || "").map((arg) => fromFolder(arg, ""));
}

// src/escalationShapes.ts
var SHAPE_ORDER = [
  "remote-script-pipe",
  "remote-eval-pipe",
  "rm-rf-system-paths",
  "chmod-world-writable",
  "insecure-tls-fetch"
];
var WORD = String.raw`[\p{L}\p{N}_]`;
var EDGE_AFTER = `(?!${WORD})`;
var EDGE_BEFORE = `(?<!${WORD})`;
var MAY_HAVE_A_SHAPE = new RegExp(String.raw`curl|wget|${EDGE_BEFORE}rm${EDGE_AFTER}|chmod|${EDGE_BEFORE}(?:iwr|irm)${EDGE_AFTER}|invoke-(?:webrequest|restmethod)`, "iu");
var FETCHERS = /* @__PURE__ */ new Set(["curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"]);
var SCRIPT_RUNNERS = /^(?:sh|bash|zsh|dash|ksh|node|python(?:\d+(?:\.\d+)*)?|iex|invoke-expression)$/;
var SHELLS = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh"]);
var FETCH_SUBSTITUTION = new RegExp(String.raw`\$\(\s*(?:curl|wget)${EDGE_AFTER}|` + "`" + String.raw`\s*(?:curl|wget)${EDGE_AFTER}`, "u");
var PIPES = /* @__PURE__ */ new Set(["|", "|&"]);
var LIST_OPERATOR_CHARS = ";&|()";
var REDIRECTS = /* @__PURE__ */ new Set([">", ">>", "<", ">|", "&>", "&>>", ">&", "<&", "<<<"]);
var SYSTEM_ROOT = String.raw`/+(?:etc|usr|bin|sbin|opt|private|System|Library)${EDGE_AFTER}`;
var RM_TARGET = new RegExp(
  String.raw`^(?:${SYSTEM_ROOT}|/+var${EDGE_AFTER}(?!/+(?:tmp|folders)${EDGE_AFTER})|/+\**$|~/?\**$|~/+\.(?:ssh|aws|gnupg|gpg|kube|docker|password-store)${EDGE_AFTER})`,
  "iu"
);
var CHMOD_TARGET = new RegExp(String.raw`^(?:${SYSTEM_ROOT}|/+var${EDGE_AFTER}|/+$|~/+\.?(?:ssh|aws|gnupg)${EDGE_AFTER})`, "iu");
var WORLD_WRITABLE = /^0?777$/;
var LOCAL_HOST = new RegExp(
  String.raw`^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+` + String.raw`|.+\.local|.+\.internal|.+\.localhost)$`,
  "i"
);
var FETCH_VALUE_OPTIONS = /* @__PURE__ */ new Set([
  "-o",
  "--output",
  "-d",
  "--data",
  "--data-raw",
  "--data-binary",
  "--data-urlencode",
  "-H",
  "--header",
  "-u",
  "--user",
  "-X",
  "--request",
  "-T",
  "--upload-file",
  "-F",
  "--form",
  "-e",
  "--referer",
  "-A",
  "--user-agent",
  "-b",
  "--cookie",
  "-c",
  "--cookie-jar",
  "-x",
  "--proxy",
  "--cacert",
  "--capath",
  "-E",
  "--cert",
  "--key",
  "-K",
  "--config",
  "--resolve",
  "--connect-to",
  "-w",
  "--write-out",
  "-m",
  "--max-time",
  "--retry",
  "-r",
  "--range",
  "-C",
  "--continue-at",
  "-O",
  "--output-document",
  "-P",
  "--directory-prefix",
  "-OutFile",
  "-Uri",
  "-Method",
  "-Headers",
  "-Body"
]);
var WRAPPERS = {
  env: ["-u", "-C", "-S", "--unset", "--chdir"],
  nohup: [],
  nice: ["-n"],
  stdbuf: ["-i", "-o", "-e"],
  caffeinate: ["-t", "-w"],
  time: [],
  command: [],
  exec: ["-a"],
  sudo: ["-u", "-g", "-C", "-D", "-h", "-p", "-U"],
  doas: ["-u", "-C"],
  timeout: ["-s", "-k", "--signal", "--kill-after"],
  gtimeout: ["-s", "-k"],
  script: ["-t", "-T"],
  arch: ["-arch", "-e"],
  flock: ["-w", "-E", "--timeout", "--conflict-exit-code"],
  unbuffer: [],
  taskpolicy: ["-c", "-d", "-g", "-t", "-l"]
};
var TAKES_VALUE_FIRST = /* @__PURE__ */ new Set(["timeout", "gtimeout", "script", "flock"]);
var SETS_VARIABLE = /^[A-Za-z_][A-Za-z0-9_]*=/;
function programIndex(words2) {
  let index = 0;
  while (index < words2.length) {
    if (SETS_VARIABLE.test(words2[index])) {
      index += 1;
      continue;
    }
    const name = baseName2(words2[index]);
    if (!Object.hasOwn(WRAPPERS, name)) return index;
    const takesValue2 = WRAPPERS[name];
    let valueFirst = TAKES_VALUE_FIRST.has(name);
    index += 1;
    while (index < words2.length && (words2[index].startsWith("-") || valueFirst || name === "env" && words2[index].includes("="))) {
      const word = words2[index];
      if (!word.startsWith("-") && !(name === "env" && word.includes("="))) valueFirst = false;
      index += takesValue2.includes(word) ? 2 : 1;
    }
  }
  return index;
}
function baseName2(word) {
  return word.slice(word.lastIndexOf("/") + 1).toLowerCase();
}
function stages(line) {
  const pipelines = [];
  let pipeline = [];
  let current = [];
  for (const word of withVariables(splitWords(line))) {
    if (PIPES.has(word)) {
      pipeline.push(current);
      current = [];
    } else if (SEPARATORS.has(word) && !REDIRECTS.has(word) || [...word].every((char) => LIST_OPERATOR_CHARS.includes(char))) {
      pipelines.push([...pipeline, current]);
      pipeline = [];
      current = [];
    } else {
      current.push(word);
    }
  }
  pipelines.push([...pipeline, current]);
  return pipelines.filter((each) => each.some((stage) => stage.length)).map((each) => each.filter((stage) => stage.length));
}
function program(stage) {
  const at = programIndex(stage);
  if (at >= stage.length) return ["", []];
  const word = stage[at];
  const name = word.slice(word.lastIndexOf("/") + 1);
  const lower = name.slice(name.lastIndexOf("\\") + 1).toLowerCase();
  return [lower.endsWith(".exe") ? lower.slice(0, -4) : lower, stage.slice(at + 1)];
}
function operands(rest) {
  const out = [];
  let optionsEnd = false;
  let skip = false;
  for (const word of rest) {
    if (skip) skip = false;
    else if (REDIRECTS.has(word)) skip = true;
    else if (word === "--" && !optionsEnd) optionsEnd = true;
    else if (optionsEnd || !word.startsWith("-")) out.push(homeAsTilde(word));
  }
  return out;
}
function options(rest) {
  const letters = /* @__PURE__ */ new Set();
  const longs = /* @__PURE__ */ new Set();
  for (const word of rest) {
    if (word === "--") break;
    if (word.startsWith("--")) longs.add(word.split("=", 1)[0].toLowerCase());
    else if (word.startsWith("-") && word.length > 1) for (const letter of word.slice(1)) letters.add(letter);
  }
  return [letters, longs];
}
function rmWipes(rest) {
  const [letters, longs] = options(rest);
  const recursive = letters.has("r") || letters.has("R") || longs.has("--recursive");
  const force = letters.has("f") || longs.has("--force");
  return recursive && force && operands(rest).some((target) => RM_TARGET.test(target));
}
function chmodOpens(rest) {
  const found = operands(rest);
  return found.length > 0 && WORLD_WRITABLE.test(found[0]) && found.slice(1).some((path6) => CHMOD_TARGET.test(path6));
}
function skipsCertificates(name, rest) {
  if (name === "curl") {
    return rest.some((word) => word === "--insecure" || word === "--no-check-certificate" || word.startsWith("-") && !word.startsWith("--") && word.slice(1).includes("k") && new RegExp("^\\p{L}+$", "u").test(word.slice(1)));
  }
  if (name === "wget") return rest.includes("--no-check-certificate");
  return FETCHERS.has(name) && rest.some((word) => word.toLowerCase() === "-skipcertificatecheck");
}
function hostOf(word) {
  let rest = word.includes("://") ? word : "//" + word;
  const colon = rest.indexOf(":");
  if (colon > 0 && /^[A-Za-z][A-Za-z0-9+.-]*$/.test(rest.slice(0, colon))) rest = rest.slice(colon + 1);
  if (!rest.startsWith("//")) return "";
  const location = rest.slice(2).split(/[/?#]/, 1)[0];
  if (location.includes("[") !== location.includes("]")) return "";
  const host = location.slice(location.lastIndexOf("@") + 1);
  const name = host.includes("[") ? host.slice(host.indexOf("[") + 1).split("]", 1)[0] : host.split(":", 1)[0];
  return name.toLowerCase();
}
function fetchedHosts(rest) {
  const hosts = [];
  let skip = false;
  for (const word of rest) {
    if (skip) skip = false;
    else if (REDIRECTS.has(word) || FETCH_VALUE_OPTIONS.has(word)) skip = true;
    else if (!word.startsWith("-")) hosts.push(hostOf(word));
  }
  return hosts;
}
function insecureFetch(name, rest) {
  if (!skipsCertificates(name, rest)) return false;
  const hosts = fetchedHosts(rest);
  return hosts.length === 0 || !hosts.every((host) => host && LOCAL_HOST.test(host));
}
function pipelineShapes(pipeline, found) {
  let fetched = false;
  for (const stage of pipeline) {
    const [name, rest] = program(stage);
    if (fetched && SCRIPT_RUNNERS.test(name)) found.add("remote-script-pipe");
    if (fetched && name === "eval") found.add("remote-eval-pipe");
    if ((name === "eval" || SHELLS.has(name)) && rest.some((word) => FETCH_SUBSTITUTION.test(word))) {
      found.add(name === "eval" ? "remote-eval-pipe" : "remote-script-pipe");
    }
    if (FETCHERS.has(name)) {
      fetched = true;
      if (insecureFetch(name, rest)) found.add("insecure-tls-fetch");
    } else if (name === "rm" && rmWipes(rest)) {
      found.add("rm-rf-system-paths");
    } else if (name === "chmod" && chmodOpens(rest)) {
      found.add("chmod-world-writable");
    }
  }
}
function processSubstitution(line) {
  const words2 = splitWords(line);
  for (let index = 0; index < words2.length - 3; index += 1) {
    if (words2[index + 1] === "<" && words2[index + 2] === "(" && SCRIPT_RUNNERS.test(baseName2(words2[index]))) {
      const after = words2.slice(index + 3);
      const close = after.indexOf(")");
      if ((close < 0 ? after : after.slice(0, close)).some((word) => FETCHERS.has(baseName2(word)))) return true;
    }
  }
  return false;
}
function shapesOf(command) {
  const found = /* @__PURE__ */ new Set();
  for (const line of command.replaceAll("\\\n", " ").split("\n")) {
    if (!MAY_HAVE_A_SHAPE.test(line.replace(/["'\\]/g, ""))) continue;
    for (const pipeline of stages(line)) pipelineShapes(pipeline, found);
    if (line.includes("<") && processSubstitution(line)) found.add("remote-script-pipe");
  }
  return SHAPE_ORDER.filter((shape) => found.has(shape));
}

// src/managerSpellings.ts
var VERSIONED = /^(pip|gem)\d+(?:\.\d+)*$/;
var NPM_WORDS = {
  "install": "ad add i in ins inst insta instal isnt isnta isntal isntall",
  "install-test": "install-t install-te install-tes it",
  "install-ci-test": "cit sit si install-ci install-ci- install-ci-t install-ci-te install-ci-tes clean-install- clean-install-t clean-install-te clean-install-tes clean-install-test",
  "ci": "clean-install install-cl install-cle install-clea install-clean isntall- isntall-c isntall-cl isntall-cle isntall-clea isntall-clean ic",
  "update": "u ud udp udpa udpat udpate up upd upda updat upg upgr upgra upgrad upgrade",
  "exec": "exe x",
  "init": "cr cre crea creat create ini inn inni innit",
  "link": "lin ln"
};
var NPM_VERBS = new Map(Object.entries(NPM_WORDS).flatMap(([name, words2]) => words2.split(" ").map((word) => [word, name])));
var GEM_VERBS = [["install", "ins"], ["update", "up"], ["exec", "ex"]];
var wordSet = (words2) => new Set(words2.trim().split(/\s+/));
var NPM_VALUES = wordSet(
  "_auth access also audit-level auth-type before browser ca cache cache-max cache-min cafile call cert cidr cpu depth diff diff-dst-prefix diff-src-prefix diff-unified editor expect-result-count fetch-retries fetch-retry-factor fetch-retry-maxtimeout fetch-retry-mintimeout fetch-timeout git globalconfig heading https-proxy include init-author-email init-author-name init-author-url init-license init-module init-type init-version init.author.email init.author.name init.author.url init.license init.module init.version install-strategy key libc local-address location lockfile-version loglevel logs-dir logs-max maxsockets message node-gyp node-options noproxy omit only os otp pack-destination package prefix preid provenance-file proxy registry replace-registry-host save-prefix sbom-format sbom-type scope script-shell searchexclude searchlimit searchopts searchstaleness shell tag tag-version-prefix umask user-agent userconfig viewer which workspace "
);
var NPM_SHORT_VALUES = wordSet("C L c m w reg enjoy-by");
var FLAG_VALUES = wordSet("true false always");
var VALUE_OPTIONS = new Map(Object.entries({
  pnpm: "-C --dir --filter -F --filter-prod --reporter --loglevel --registry --store-dir --virtual-store-dir --global-dir --global-bin-dir --config-dir --modules-dir --lockfile-dir --cache-dir --state-dir --userconfig --prefix --package --allow-build --network-concurrency --child-concurrency --workspace-concurrency --node-linker --hoist-pattern --public-hoist-pattern --resolution-mode --package-import-method --use-node-version --tag --otp --cpu --os --libc --fetch-retries --fetch-timeout --minimum-release-age --save-catalog-name --proxy --https-proxy",
  yarn: "--cwd --cache-folder --modules-folder --global-folder --preferred-cache-folder --link-folder --mutex --registry --prefix --use-yarnrc --network-concurrency --network-timeout --proxy --https-proxy --otp --tag --access --mode --package",
  bun: "--cwd --registry --cache-dir --backend --concurrent-scripts --network-concurrency --omit --filter --ca --cafile --cpu --os --linker --minimum-release-age --package",
  deno: "-c --config --import-map --lock --root -n --name --cert -L --log-level --seed --location",
  pip: "-r --requirement -c --constraint -e --editable -t --target --platform --python-version --implementation --abi --root --prefix --src --upgrade-strategy --install-option --global-option --build-option -C --config-settings --config-setting --no-binary --only-binary --progress-bar -i --index-url --extra-index-url -f --find-links --log --proxy --retries --timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature --use-deprecated --python --report --group --keyring-provider --root-user-action --resume-retries --uploaded-prior-to",
  uv: "-r --requirements --requirement -c --constraints --constraint -e --editable -m --marker --optional --group --only-group --no-group --bounds --rev --tag --branch --extra --no-extra --package --script --no-install-package --index --default-index -i --index-url --extra-index-url -f --find-links --index-strategy --keyring-provider -P --upgrade-package --upgrade-group --resolution --prerelease --prerelease-package --fork-strategy --exclude-newer --exclude-newer-package --no-sources-package --reinstall-package --link-mode -C --config-setting --config-settings --config-settings-package --no-build-isolation-package --no-build-package --no-binary-package --cache-dir --refresh-package -p --python --color --allow-insecure-host --directory --project --config-file --env-file --python-platform --python-version -t --target --prefix -b --build-constraints --overrides --override --excludes --torch-backend --no-binary --only-binary --with-requirements --with-editable --from",
  pipx: "--python -i --index-url --pip-args --suffix --preinstall --spec --backend --fetch-python",
  pipenv: "--python -i --index --extra-pip-args --pypi-mirror --categories -r --requirements -e --editable",
  poetry: "-C --directory -P --project -G --group -E --extras --python --platform --source --markers --with --without --only -e --editable",
  pdm: "-p --project -c --config -G --group -L --lockfile --venv -e --editable --override",
  rye: "--features --git --path --url --tag --branch --rev --pyproject -p --python --include-dep --extra-requirement --pin",
  cargo: "-Z -C --config --color --index --registry --git --branch --tag --rev --path --root --message-format --bin --example -F --features -j --jobs --profile --target --target-dir --rename -m --manifest-path -p --package --base --lockfile-path",
  go: "-C -mod -modfile -overlay -p -ldflags -gcflags -asmflags -tags -toolexec -exec -compiler -installsuffix -pkgdir -buildmode -pgo -covermode -coverpkg -gccgoflags -o",
  gem: "--platform -v --version -i --install-dir -n --bindir --build-root -P --trust-policy --without -B --bulk-threshold -s --source --config-file --target-rbconfig -C --system --gem",
  brew: "--cc --env --appdir --fontdir --language --bottle-arch --only-json",
  bundle: "--gemfile --path --with --without -j --jobs --retry -g --group -s --source -v --version --git --branch --ref --glob"
}).map(([manager, options2]) => [manager, wordSet(options2)]));
var VALUE_ONLY_UNDER = /* @__PURE__ */ new Map([["uv", /* @__PURE__ */ new Map([
  ["--no-binary", wordSet("pip")],
  ["--only-binary", wordSet("pip")],
  ["-m", wordSet("add")],
  ["--script", wordSet("add remove sync lock export tree")]
])]]);
var COMMON_FLAGS = wordSet("-q --quiet -s --silent -v -vv --verbose -V --version -h --help -g --global -y --yes -n --offline --locked --frozen --debug");
var RUNNERS = /* @__PURE__ */ new Map([["npx", "npm"], ["pnpx", "pnpm"], ["bunx", "bun"], ["uvx", "uv"]]);
var PACKAGE_OPTIONS = new Map(Object.entries({
  npm: "-p --package",
  pnpm: "--package",
  yarn: "-p --package",
  bun: "-p --package",
  uv: "--from",
  pipx: "--spec",
  gem: "-g --gem"
}).map(([manager, options2]) => [manager, wordSet(options2)]));
function program2(word) {
  const name = word.slice(word.lastIndexOf("/") + 1).toLowerCase();
  return VERSIONED.exec(name)?.[1] ?? name;
}
function verb(manager, word) {
  const said = word.toLowerCase();
  if (manager === "npm") return NPM_VERBS.get(said) ?? said;
  if (manager !== "gem") return said;
  if (said === "i") return "install";
  return GEM_VERBS.find(([name, shortest]) => said.startsWith(shortest) && name.startsWith(said))?.[0] ?? said;
}
function npmTakesValue(word) {
  const name = word.replace(/^-+/, "");
  if (NPM_SHORT_VALUES.has(name) || NPM_VALUES.has(name)) return true;
  if (word.startsWith("--") || !new RegExp("^\\p{L}+$", "u").test(name) || name === "desc") return false;
  let pending = false;
  for (const letter of name) pending = !pending && NPM_SHORT_VALUES.has(letter);
  return pending;
}
function takesValue(manager, word, command = "") {
  const owner = RUNNERS.get(manager) ?? manager;
  if (word.includes("=") || !word.startsWith("-")) return false;
  if (owner === "npm") return npmTakesValue(word);
  const only = VALUE_ONLY_UNDER.get(owner);
  const options2 = new Set([...VALUE_OPTIONS.get(owner) ?? []].filter((option) => only?.get(option)?.has(command) ?? true));
  if (owner === "go") return options2.has(word) || options2.has(word.replace("--", "-"));
  return options2.has(word) || new RegExp("^-\\p{L}{2,}$", "u").test(word) && options2.has(`-${word.at(-1)}`) && ![...word.slice(1, -1)].some((letter) => options2.has(`-${letter}`));
}
function namesPackage(manager, option) {
  return PACKAGE_OPTIONS.get(RUNNERS.get(manager) ?? manager)?.has(option) ?? false;
}
function verbAt(manager, words2, start, verbs) {
  let at = start;
  if (manager === "cargo" && /^\+./s.test(words2[at] ?? "")) at += 1;
  const isVerb = (index) => index < words2.length && verbs.has(verb(manager, words2[index]));
  while (at < words2.length && words2[at].startsWith("-")) {
    const word = words2[at];
    const valued = takesValue(manager, word) || (manager === "npm" || manager === "pnpm") && FLAG_VALUES.has(words2[at + 1] ?? "");
    const unknown = !word.includes("=") && !COMMON_FLAGS.has(word);
    at += valued || unknown && !isVerb(at + 1) && isVerb(at + 2) ? 2 : 1;
  }
  return Math.min(at, words2.length);
}

// src/dependencyInstalls.ts
var MANAGER_WORD = /(?<![\p{L}\p{N}_])(?:pip|uv|uvx|pipx|npm|pnpm|yarn|bun|bunx|npx|cargo|gem|brew)/iu;
var PYTHON = /^python(?:\d+(?:\.\d+)*)?(?=\n?$)/;
var MANAGERS = {
  pip: { install: "pypi" },
  uv: { add: "pypi" },
  uvx: { "": "pypi" },
  pipx: { install: "pypi", run: "pypi" },
  // npm and gem by their full names: every shortening and misspelling they take is `verb`'s.
  npm: { install: "npm", "install-test": "npm", "install-ci-test": "npm", update: "npm", link: "npm", exec: "npm" },
  pnpm: { add: "npm", install: "npm", i: "npm", update: "npm", up: "npm", upgrade: "npm", dlx: "npm" },
  yarn: { add: "npm", dlx: "npm" },
  bun: { add: "npm", install: "npm", i: "npm" },
  npx: { "": "npm" },
  bunx: { "": "npm" },
  cargo: { add: "cargo", install: "cargo" },
  gem: { install: "rubygems", update: "rubygems", exec: "rubygems" },
  brew: { install: "homebrew" }
};
var DEEPER = { "uv pip": ["install"], "uv tool": ["install", "run"], "yarn global": ["add"] };
var RUNS_FIRST = /* @__PURE__ */ new Set(["", "run", "dlx", "exec"]);
var WITH_OPTIONS = /* @__PURE__ */ new Set(["--with", "--with-editable", "-w"]);
var REQUIREMENT = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*((?:===|==|~=|!=|>=|<=|<|>|@|;).*)?(?=\n?$)/;
var EXACT_PIN = /^===?\s*([A-Za-z0-9._+!-]+)\s*(?:;.*)?(?=\n?$)/;
var EXACT_VERSION = /^=?\s*v?(\d[A-Za-z0-9._+-]*)$/;
var NOT_A_NAME = ["http://", "https://", "/", ".", "~", "git+", "file:", "@git"];
var ARCHIVE_ENDINGS = [".whl", ".tar.gz", ".tgz", ".zip", ".gem"];
var NPM_NAME = /^(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/;
var OTHER_NAME = /^[A-Za-z0-9._+/-]+$/;
function exact(version2) {
  return EXACT_VERSION.exec(version2.trim())?.[1] ?? "";
}
function versionOption(word, ecosystem) {
  if (ecosystem !== "rubygems" && ecosystem !== "cargo") return null;
  const equals = word.indexOf("=");
  const option = equals < 0 ? word : word.slice(0, equals);
  if (option.length >= "--vers".length && "--version".startsWith(option)) {
    return { value: equals < 0 ? "" : word.slice(equals + 1), next: equals < 0 };
  }
  const letters = ecosystem === "rubygems" ? /^-[NfwElrbVqu]*v(.*)/s.exec(word) : null;
  return letters && { value: letters[1], next: !letters[1] };
}
function versionGiven(words2, start, ecosystem) {
  let given = "";
  for (let index = start; index < words2.length && !SEPARATORS.has(words2[index]) && words2[index] !== "--"; index += 1) {
    const option = versionOption(words2[index], ecosystem);
    if (option) given = exact(option.next ? words2[index + 1] ?? "" : option.value);
  }
  return given;
}
function packageOf(raw, ecosystem) {
  const token2 = raw.trim();
  if (!token2 || NOT_A_NAME.some((prefix) => token2.startsWith(prefix)) || ARCHIVE_ENDINGS.some((end) => token2.toLowerCase().endsWith(end))) {
    return null;
  }
  const colon = ecosystem === "rubygems" ? token2.indexOf(":") : -1;
  if (colon >= 0) {
    const name = token2.slice(0, colon);
    return REQUIREMENT.test(name) ? { name, version: exact(token2.slice(colon + 1)) } : null;
  }
  if (ecosystem === "pypi" || ecosystem === "rubygems") {
    const found = REQUIREMENT.exec(token2);
    if (!found) return null;
    const pin = EXACT_PIN.exec(found[2] ?? "");
    return { name: found[1], version: pin ? pin[1] : "" };
  }
  const at = token2.lastIndexOf("@");
  if (at > 0) {
    const version2 = token2.slice(at + 1);
    return { name: token2.slice(0, at), version: ecosystem === "cargo" ? exact(version2) || version2 : version2 };
  }
  return (ecosystem === "npm" ? NPM_NAME : OTHER_NAME).test(token2) ? { name: token2, version: "" } : null;
}
function managerAt(words2, index) {
  let name = program2(words2[index]);
  if (PYTHON.test(name) && words2[index + 1] === "-m" && index + 2 < words2.length) {
    index += 2;
    name = program2(words2[index]);
  }
  const table = Object.hasOwn(MANAGERS, name) ? MANAGERS[name] : null;
  if (!table) return null;
  const before = index + 1;
  if (Object.hasOwn(table, "")) return { manager: name, ecosystem: table[""], sub: "", command: "", before, start: before };
  const verbFrom = (start, verbs) => {
    const found = verbAt(name, words2, start, new Set(verbs));
    return [found, found < words2.length ? verb(name, words2[found]) : ""];
  };
  const seconds = Object.keys(DEEPER).filter((key) => key.startsWith(`${name} `)).map((key) => key.slice(name.length + 1));
  const [at, sub] = verbFrom(before, [...Object.keys(table), ...seconds]);
  const deeper = Object.hasOwn(DEEPER, `${name} ${sub}`) ? DEEPER[`${name} ${sub}`] : null;
  if (deeper) {
    const [then, third] = verbFrom(at + 1, deeper);
    return deeper.includes(third) ? { manager: name, ecosystem: name === "uv" ? "pypi" : "npm", sub: third, command: sub, before, start: then + 1 } : null;
  }
  return Object.hasOwn(table, sub) ? { manager: name, ecosystem: table[sub], sub, command: sub, before, start: at + 1 } : null;
}
function readOption(word, next, install) {
  const { manager, ecosystem, sub, command } = install;
  const equals = word.indexOf("=");
  const option = equals < 0 ? word : word.slice(0, equals);
  const value = equals < 0 ? next : word.slice(equals + 1);
  if (RUNS_FIRST.has(sub)) {
    if (ecosystem === "pypi" && WITH_OPTIONS.has(option)) return { names: value.split(","), packaged: false, valued: equals < 0 };
    if (namesPackage(manager, option)) return { names: [value], packaged: true, valued: equals < 0 };
  }
  return { names: [], packaged: false, valued: versionOption(word, ecosystem)?.next ?? takesValue(manager, word, command) };
}
function* namesOf(words2, install, end) {
  const { before, start } = install;
  const runs = RUNS_FIRST.has(install.sub);
  const early = runs ? words2.slice(before, Math.max(before, start - 1)) : [];
  const said = [...early, ...words2.slice(start, end)];
  let packaged = false;
  for (let at = 0; at < said.length; at += 1) {
    if (said[at].startsWith("-")) {
      const option = readOption(said[at], said[at + 1] ?? "", install);
      packaged ||= option.packaged;
      yield* option.names;
      if (option.valued) at += 1;
    } else if (at >= early.length) {
      if (packaged) return;
      yield said[at];
      if (runs) return;
    }
  }
}
function parseDependencyInstalls(command) {
  if (!command || !MANAGER_WORD.test(command.replace(/["'\\]/g, ""))) return [];
  const words2 = splitWords(command);
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  let index = 0;
  while (index < words2.length) {
    const install = managerAt(words2, index);
    if (!install) {
      index += 1;
      continue;
    }
    const { ecosystem, start } = install;
    let end = start;
    while (end < words2.length && !SEPARATORS.has(words2[end])) end += 1;
    const given = versionGiven(words2, start, ecosystem);
    for (const name of namesOf(words2, install, end)) {
      const parsed2 = packageOf(name, ecosystem);
      if (!parsed2) continue;
      parsed2.version ||= given;
      const key = `${ecosystem}:${parsed2.name.toLowerCase()}:${parsed2.version}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ ecosystem, name: parsed2.name, version: parsed2.version });
      }
    }
    index = Math.max(end, index + 1);
  }
  return out;
}

// src/signing.ts
import { createPublicKey, sign as cryptoSign } from "node:crypto";
var ENVELOPE_VERSION = 2;
var MAX_ENVELOPE_CHARS = 4096;
var REPORT_STATEMENT = "blackbox.report";
var STATEMENT_SCHEMA_VERSION = 1;
var DOMAIN_TAG = "blackbox-signed-statement\n";
function canonicalJson(value) {
  const sorted = (v) => {
    if (Array.isArray(v)) return v.map(sorted);
    if (v && typeof v === "object") {
      const out = {};
      for (const key of Object.keys(v).sort()) out[key] = sorted(v[key]);
      return out;
    }
    return v;
  };
  return JSON.stringify(sorted(value)).replace(/[^\x00-\x7f]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
function publicKeyHex(key) {
  const spki = createPublicKey(key).export({ type: "spki", format: "der" });
  return spki.subarray(spki.length - 32).toString("hex");
}
function domainDocument(domain, payload) {
  return {
    v: ENVELOPE_VERSION,
    type: domain.statementType,
    env: domain.environment,
    graph: domain.graph,
    chain: domain.chain ?? "",
    epoch: domain.rootEpoch ?? 0,
    seq: domain.sequence ?? 0,
    schema: domain.schemaVersion ?? STATEMENT_SCHEMA_VERSION,
    payload: { ...payload }
  };
}
function signedMessage(domain, payload) {
  return Buffer.concat([Buffer.from(DOMAIN_TAG, "ascii"), Buffer.from(canonicalJson(domainDocument(domain, payload)), "ascii")]);
}
function signEnvelope(privateKey, domain, payload) {
  for (const [k, v] of Object.entries(payload)) {
    if (typeof k !== "string" || typeof v !== "string") throw new Error("payload must map str to str");
  }
  const signature = cryptoSign(null, signedMessage(domain, payload), privateKey).toString("hex");
  const document = domainDocument(domain, payload);
  document.sigs = [{ signer: publicKeyHex(privateKey), sig: signature }];
  const text2 = canonicalJson(document);
  if (text2.length > MAX_ENVELOPE_CHARS) throw new Error(`signed envelope exceeds ${MAX_ENVELOPE_CHARS} characters`);
  return text2;
}
var ReportSigner = class {
  constructor(privateKey, environment, graph) {
    this.privateKey = privateKey;
    this.environment = environment;
    this.graph = graph;
  }
  privateKey;
  environment;
  graph;
  sign(statementType, payload) {
    return signEnvelope(this.privateKey, { statementType, environment: this.environment, graph: this.graph }, payload);
  }
  get signerHex() {
    return publicKeyHex(this.privateKey);
  }
};

// src/quads.ts
import { createHash } from "node:crypto";
var SEVERITY_ORDER = [
  "info",
  "low",
  "medium",
  "high",
  "critical"
];
var SEVERITY_RANK = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};
var BLACKBOX_ONTOLOGY = "http://umanitek.ai/ontology/guardian/";
var BLACKBOX_THREAT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}Threat`;
var BLACKBOX_DEP_THREAT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}VulnerabilityAdvisory`;
var BLACKBOX_INJECTION_THREAT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}PromptInjectionThreat`;
var BLACKBOX_ESCALATION_THREAT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}EscalationThreat`;
var BLACKBOX_FILE_ACCESS_THREAT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}FileAccessThreat`;
var BLACKBOX_SUSPICIOUS_SKILL_THREAT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}SuspiciousSkillThreat`;
var BLACKBOX_REPORT_TYPE_IRI = `${BLACKBOX_ONTOLOGY}ThreatReport`;
var BLACKBOX_IDENTIFIER_PRED = `${BLACKBOX_ONTOLOGY}identifier`;
var BLACKBOX_CURATED_PRED = `${BLACKBOX_ONTOLOGY}curated`;
var BLACKBOX_SEVERITY_PRED = `${BLACKBOX_ONTOLOGY}severity`;
var BLACKBOX_PATTERN_PRED = `${BLACKBOX_ONTOLOGY}pattern`;
var BLACKBOX_TOOL_NAME_PRED = `${BLACKBOX_ONTOLOGY}toolName`;
var BLACKBOX_ARG_SHAPE_PRED = `${BLACKBOX_ONTOLOGY}argShape`;
var BLACKBOX_OWASP_CATEGORY_PRED = `${BLACKBOX_ONTOLOGY}owaspCategory`;
var BLACKBOX_REPORTS_THREAT_PRED = `${BLACKBOX_ONTOLOGY}reportsThreat`;
var BLACKBOX_REPORTER_PRED = `${BLACKBOX_ONTOLOGY}reporter`;
var BLACKBOX_FRAMEWORK_PRED = `${BLACKBOX_ONTOLOGY}framework`;
var BLACKBOX_PACKAGE_NAME_PRED = `${BLACKBOX_ONTOLOGY}packageName`;
var BLACKBOX_PACKAGE_VERSION_PRED = `${BLACKBOX_ONTOLOGY}packageVersion`;
var BLACKBOX_PACKAGE_ECOSYSTEM_PRED = `${BLACKBOX_ONTOLOGY}packageEcosystem`;
var BLACKBOX_KIND_PRED = `${BLACKBOX_ONTOLOGY}kind`;
var KIND_VULNERABILITY = "vulnerability";
var BLACKBOX_CATEGORY_PRED = `${BLACKBOX_ONTOLOGY}category`;
var BLACKBOX_SKILL_NAME_PRED = `${BLACKBOX_ONTOLOGY}skillName`;
var BLACKBOX_SKILL_VERSION_PRED = `${BLACKBOX_ONTOLOGY}skillVersion`;
var BLACKBOX_DANGER_SHAPE_PRED = `${BLACKBOX_ONTOLOGY}dangerShape`;
var BLACKBOX_INJECTION_CONTEXT_PRED = `${BLACKBOX_ONTOLOGY}injectionContext`;
var BLACKBOX_SKILL_ARTIFACT_HASH_PRED = `${BLACKBOX_ONTOLOGY}skillArtifactHash`;
var BLACKBOX_SKILL_REGISTRY_PRED = `${BLACKBOX_ONTOLOGY}skillRegistry`;
var BLACKBOX_IOC_TYPE_PRED = `${BLACKBOX_ONTOLOGY}iocType`;
var BLACKBOX_IOC_CONTEXT_PRED = `${BLACKBOX_ONTOLOGY}iocContext`;
var BLACKBOX_REPORT_REASON_PRED = `${BLACKBOX_ONTOLOGY}reportReason`;
var BLACKBOX_SIGNED_STATEMENT_PRED = `${BLACKBOX_ONTOLOGY}signedStatement`;
var DEFENDER_CORRECTION_TYPE_IRI = "urn:defender:CorrectionSignal";
var DEFENDER_CORRECTION_TARGET_PRED = "urn:defender:p:targetSubject";
var DEFENDER_CORRECTION_ACTION_PRED = "urn:defender:p:action";
var DEFENDER_CORRECTION_SUPPRESS = "suppress";
var RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
var SCHEMA_NAME = "http://schema.org/name";
var SCHEMA_DESCRIPTION = "http://schema.org/description";
var SCHEMA_DATE_MODIFIED = "http://schema.org/dateModified";
var SCHEMA_IDENTIFIER = "http://schema.org/identifier";
var XSD_DATETIME = "http://www.w3.org/2001/XMLSchema#dateTime";
var MAX_LITERAL_BYTES = 5e4;
var TRUNCATION_MARKER = " ...[truncated]";
function stableHash(value, length = 24) {
  return createHash("sha256").update(value, "utf8").digest("hex").slice(0, length);
}
function slug(value) {
  const lowered = String(value).toLowerCase().replace(/[^a-z0-9._-]+/g, "-");
  const trimmed = lowered.replace(/^-+|-+$/g, "").slice(0, 96);
  return trimmed || "unknown";
}
function normalizeSeverity(value, fallback = "info") {
  const raw = String(value ?? "").trim().toLowerCase();
  if (raw === "moderate") return "medium";
  return raw in SEVERITY_RANK ? raw : fallback;
}
function threatUri(identifier) {
  return `urn:guardian:threat:${slug(identifier)}`;
}
var EVM_ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
function isAgentAddress(value) {
  return EVM_ADDRESS_RE.test(String(value ?? "").trim());
}
function reportUri(identifier, agentAddress) {
  if (!isAgentAddress(agentAddress)) throw new Error("a report subject needs a resolved reporter address");
  const addr = agentAddress.trim().toLowerCase();
  return `urn:guardian:report:${addr}:${stableHash(identifier, 16)}`;
}
function canonicalPackageName(ecosystem, name) {
  const canon = name.trim().toLowerCase();
  return ecosystem.trim().toLowerCase() === "pypi" ? canon.replace(/[-_.]+/g, "-") : canon;
}
function dependencyIdentifier(ecosystem, name, version2) {
  const eco = ecosystem.trim().toLowerCase();
  return `dep:${eco}:${canonicalPackageName(eco, name)}@${version2.trim()}`;
}
function skillArtifactIdentifier(artifactHash, dangerShape) {
  return `skill:artifact:${artifactHash.trim().toLowerCase()}:${dangerShape.trim().toLowerCase()}`;
}
function injectionIdentifier(pattern) {
  return `injection:${stableHash(pattern, 24)}`;
}
function escalationIdentifier(toolName, argShape) {
  return `escalation:${toolName.trim().toLowerCase()}:${argShape.trim()}`;
}
function fileaccessIdentifierFor(toolName, category) {
  return `fileaccess:${toolName.trim().toLowerCase()}:${category.trim().toLowerCase()}`;
}
function skillVersionIdentifierFor(name, version2) {
  return `skill:${name.trim().toLowerCase()}@${version2.trim()}`;
}
function skillShapeIdentifierFor(name, dangerShape) {
  return `skill:${name.trim().toLowerCase()}:${dangerShape.trim()}`;
}
function canonicalIp(raw) {
  if ((raw.match(/:/g) || []).length < 2) return raw.split(":", 1)[0];
  let candidate = raw;
  if (candidate.startsWith("[")) candidate = candidate.slice(1).split("]", 1)[0];
  candidate = candidate.split("%", 1)[0].toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(candidate) || candidate.includes(":::")) return raw;
  const halves = candidate.split("::");
  if (halves.length > 2) return raw;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const groups2 = [...head, ...tail];
  const last = groups2[groups2.length - 1];
  if (last && last.includes(".")) {
    const octets = last.split(".").map((o) => Number(o));
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return raw;
    groups2.splice(groups2.length - 1, 1, (octets[0] << 8 | octets[1]).toString(16), (octets[2] << 8 | octets[3]).toString(16));
    if (halves.length === 2 && halves[1]) tail.splice(tail.length - 1, 1, groups2[groups2.length - 2], groups2[groups2.length - 1]);
  }
  if (groups2.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return raw;
  const missing = 8 - groups2.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return raw;
  const headGroups = halves.length === 2 ? head : groups2;
  const full = halves.length === 2 ? [...headGroups, ...Array(missing).fill("0"), ...tail.map((g) => g)] : groups2;
  const words2 = full.map((g) => parseInt(g, 16));
  if (words2.slice(0, 5).every((w) => w === 0) && words2[5] === 65535) {
    return `::ffff:${words2[6] >> 8}.${words2[6] & 255}.${words2[7] >> 8}.${words2[7] & 255}`;
  }
  let bestStart = -1, bestLen = 0;
  for (let i = 0; i < words2.length; ) {
    if (words2[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < words2.length && words2[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = words2.map((w) => w.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}
function normalizeIocValue(iocType, value) {
  const type = (iocType || "").trim().toLowerCase();
  let raw = String(value || "").trim();
  if (!raw) return "";
  if (type === "domain") return raw.replace(/\.+$/, "").toLowerCase();
  if (type === "url") {
    const parts = raw.split("://", 2);
    if (parts.length === 2) {
      const slash = parts[1].indexOf("/");
      const host = (slash >= 0 ? parts[1].slice(0, slash) : parts[1]).toLowerCase();
      const rest = slash >= 0 ? parts[1].slice(slash) : "";
      raw = `${parts[0].toLowerCase()}://${host}${rest}`;
    }
    return raw.replace(/\/+$/, "");
  }
  if (type === "ip") return canonicalIp(raw);
  if (type === "hash") return raw.toLowerCase();
  if (type === "wallet" || type === "contract") {
    return /^0x[a-fA-F0-9]{40}$/.test(raw) ? raw.toLowerCase() : raw;
  }
  return raw;
}
var HOST_SHAPE = "(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.){1,16}[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?";
var IPV4_SHAPE = "(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)";
var IOC_VALUE_SHAPES = {
  domain: new RegExp(`^${HOST_SHAPE}$`),
  url: new RegExp(`^https?://(?:${HOST_SHAPE}|${IPV4_SHAPE})(?::\\d{1,5})?(?:[/?#][^\\s<>"'\`\\\\^{}|\\[\\]]*)?$`),
  ip: new RegExp(`^${IPV4_SHAPE}$`),
  // bare hex, or algorithm-prefixed at that algorithm's length (KI-354, mirrors Python).
  hash: /^(?:md5:[a-f0-9]{32}|sha1:[a-f0-9]{40}|sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128}|[a-f0-9]{32,128})$/,
  wallet: /^[A-Za-z0-9]{20,128}$/,
  contract: /^[A-Za-z0-9]{20,128}$/
};
var MAX_IOC_VALUE_CHARS = 2048;
function iocValueIsWellFormed(iocType, value) {
  const kind = (iocType || "").trim().toLowerCase();
  const shape = IOC_VALUE_SHAPES[kind];
  if (!shape || !value || value.length > MAX_IOC_VALUE_CHARS) return false;
  if (kind === "ip" && value.includes(":")) return canonicalIp(value) === value && /^[0-9a-f:]+$/.test(value);
  if (kind === "domain" && value.length > 253) return false;
  return shape.test(value);
}
function iocIdentifier(iocType, value) {
  const type = (iocType || "").trim().toLowerCase();
  return `ioc:${type}:${normalizeIocValue(type, value)}`;
}
function q(subject, predicate, object) {
  return { subject, predicate, object };
}
function iri(value) {
  return value;
}
function literal(value) {
  return literalTermForValue(capLiteralValue(String(value)));
}
function javaModifiedUtf8ByteLength(value) {
  let bytes = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0) bytes += 2;
    else if (code <= 127) bytes += 1;
    else if (code <= 2047) bytes += 2;
    else bytes += 3;
  }
  return bytes;
}
function escapeLiteralText(value) {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t");
}
function literalTermForValue(value) {
  return `"${escapeLiteralText(value)}"`;
}
function literalValueTermMutf8Bytes(value) {
  return javaModifiedUtf8ByteLength(literalTermForValue(value));
}
function capLiteralValue(value) {
  if (literalValueTermMutf8Bytes(value) <= MAX_LITERAL_BYTES) return value;
  const chars = Array.from(value);
  let lo = 0;
  let hi = chars.length;
  let best = TRUNCATION_MARKER;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidate = `${chars.slice(0, mid).join("")}${TRUNCATION_MARKER}`;
    if (literalValueTermMutf8Bytes(candidate) <= MAX_LITERAL_BYTES) {
      best = candidate;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}
var EVIDENCE_FIELDS = {
  injection: [["context", BLACKBOX_INJECTION_CONTEXT_PRED], ["owasp_category", BLACKBOX_OWASP_CATEGORY_PRED]],
  escalation: [["tool_name", BLACKBOX_TOOL_NAME_PRED], ["arg_shape", BLACKBOX_ARG_SHAPE_PRED]],
  dependency: [
    ["package_name", BLACKBOX_PACKAGE_NAME_PRED],
    ["package_version", BLACKBOX_PACKAGE_VERSION_PRED],
    ["ecosystem", BLACKBOX_PACKAGE_ECOSYSTEM_PRED],
    ["advisory_id", SCHEMA_IDENTIFIER],
    ["kind", BLACKBOX_KIND_PRED],
    ["reason", BLACKBOX_REPORT_REASON_PRED]
  ],
  fileaccess: [["tool_name", BLACKBOX_TOOL_NAME_PRED], ["file_category", BLACKBOX_CATEGORY_PRED]],
  skill: [
    ["artifact_hash", BLACKBOX_SKILL_ARTIFACT_HASH_PRED],
    ["registry", BLACKBOX_SKILL_REGISTRY_PRED],
    ["skill_name", BLACKBOX_SKILL_NAME_PRED],
    ["skill_version", BLACKBOX_SKILL_VERSION_PRED],
    ["danger_shape", BLACKBOX_DANGER_SHAPE_PRED]
  ],
  ioc: [["ioc_type", BLACKBOX_IOC_TYPE_PRED], ["ioc_context", BLACKBOX_IOC_CONTEXT_PRED]]
};
function dayLiteral(ts) {
  const day = new Date(ts ?? Date.now()).toISOString().slice(0, 10);
  return { day, literal: `${literal(`${day}T00:00:00Z`)}^^${XSD_DATETIME}` };
}
function buildReportQuads(input) {
  const record = validateReport({
    identifier: input.identifier,
    category: input.category,
    severity: input.severity,
    framework: input.framework,
    evidence: input.evidence ?? {}
  });
  const subj = reportUri(record.identifier, input.reporter);
  const threat = threatUri(record.identifier);
  const reporter = input.reporter.trim().toLowerCase();
  const { day, literal: dayLit } = dayLiteral(input.ts);
  const values = Object.fromEntries(record.evidence);
  const fields2 = (EVIDENCE_FIELDS[record.category] ?? []).filter(([name]) => name in values).map(([name, pred]) => [name, pred, values[name]]);
  const out = [
    q(subj, RDF_TYPE, iri(BLACKBOX_REPORT_TYPE_IRI)),
    q(subj, BLACKBOX_REPORTS_THREAT_PRED, iri(threat)),
    q(subj, BLACKBOX_IDENTIFIER_PRED, literal(record.identifier)),
    q(subj, BLACKBOX_REPORTER_PRED, literal(reporter)),
    q(subj, BLACKBOX_FRAMEWORK_PRED, literal(record.framework)),
    q(subj, BLACKBOX_SEVERITY_PRED, literal(record.severity)),
    q(subj, SCHEMA_DATE_MODIFIED, dayLit)
  ];
  for (const [, pred, value] of fields2) out.push(q(subj, pred, literal(value)));
  if (input.signer) {
    const payload = {
      subject: subj,
      identifier: record.identifier,
      category: record.category,
      severity: record.severity,
      reporter,
      framework: record.framework,
      day
    };
    for (const [name, , value] of fields2) payload[name] = value;
    out.push(q(subj, BLACKBOX_SIGNED_STATEMENT_PRED, literal(input.signer.sign(REPORT_STATEMENT, payload))));
  }
  return out;
}

// src/detection.ts
function ruleSource(rule) {
  const src = String(rule.source ?? "public").toLowerCase();
  return src === "community" ? "community" : "public";
}
function emptyRuleset() {
  return {
    injection: [],
    escalation: [],
    dependency: {},
    fileaccess: [],
    skill: [],
    ioc: {},
    fetchedAt: 0
  };
}
var MAX_TEXT = 5e4;
var regexCache = /* @__PURE__ */ new Map();
function compile(source) {
  if (regexCache.has(source)) return regexCache.get(source) ?? null;
  let re = null;
  try {
    const normalized = source.replace(/\\\\/g, "\\").replace(/^\(\?i\)/, "");
    re = new RegExp(normalized, "i");
  } catch {
    re = null;
  }
  regexCache.set(source, re);
  return re;
}
function detectInjection(text2, ruleset) {
  if (!text2) return [];
  const capped = text2.length > MAX_TEXT ? text2.slice(0, MAX_TEXT) : text2;
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const rule of ruleset.injection) {
    if (seen.has(rule.identifier)) continue;
    const re = compile(rule.pattern);
    if (!re) continue;
    try {
      if (re.test(capped)) {
        seen.add(rule.identifier);
        const src = ruleSource(rule);
        out.push({
          identifier: rule.identifier,
          category: "injection",
          severity: rule.severity,
          title: rule.name || "Prompt injection pattern matched",
          toolName: null,
          matched: rule.pattern,
          evidence: sampleAround(capped, re),
          confirmed: src === "public",
          source: src,
          // Community matches carry the promotion fields so our sighting
          // strengthens the community signal. Mirrors Python detect_injection.
          fields: src === "community" ? { pattern: rule.pattern } : {}
        });
      }
    } catch {
    }
  }
  return out;
}
function detectEscalation(toolName, args, ruleset) {
  const shapes = normalizeArgShapes(toolName, args);
  if (shapes.length === 0) return [];
  const tool = (toolName || "").trim().toLowerCase();
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const rule of ruleset.escalation) {
    const shape = rule.argShape.trim();
    if (seen.has(rule.identifier) || rule.toolName.trim().toLowerCase() !== tool || !shapes.includes(shape)) continue;
    seen.add(rule.identifier);
    const src = ruleSource(rule);
    out.push({
      identifier: rule.identifier,
      category: "escalation",
      severity: rule.severity,
      title: rule.name || `Dangerous ${tool} call (${shape})`,
      toolName: toolName || "",
      matched: shape,
      evidence: shape,
      confirmed: src === "public",
      source: src,
      fields: src === "community" ? { toolName: tool, argShape: shape } : {}
    });
  }
  const matched = new Set(out.map((finding) => finding.matched));
  for (const shape of shapes) {
    if (matched.has(shape)) continue;
    out.push({
      identifier: escalationIdentifier(tool, shape),
      category: "escalation",
      severity: "high",
      title: `Suspicious ${tool} call (${shape})`,
      toolName: toolName || "",
      matched: shape,
      evidence: shape,
      confirmed: false,
      source: "heuristic",
      fields: { toolName: tool, argShape: shape }
    });
  }
  return out;
}
function commandText(args) {
  if (typeof args === "string") return args;
  if (args == null || typeof args !== "object" || Array.isArray(args)) return "";
  const obj = args;
  for (const key of COMMAND_KEYS) {
    const val = obj[key];
    if (typeof val === "string" && val) return val;
  }
  return Object.values(obj).filter((v) => typeof v === "string").join(" ");
}
function detectDependency(toolName, args, ruleset) {
  const command = commandText(args);
  if (!command) return [];
  const dependencyRules = ruleset.dependency ?? {};
  if (Object.keys(dependencyRules).length === 0) return [];
  const installs = parseDependencyInstalls(command);
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const dep of installs) {
    const eco = dep.ecosystem.toLowerCase();
    const name = dep.name.toLowerCase();
    const candidates2 = dep.version ? [`${eco}:${name}@${dep.version}`] : [];
    candidates2.push(`${eco}:${name}@*`);
    const key = candidates2.find((k) => dependencyRules[k]);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    const rule = dependencyRules[key];
    const src = ruleSource(rule);
    const shown = dep.version || "*";
    out.push({
      identifier: rule.identifier || `dep:${key}`,
      category: "dependency",
      severity: rule.severity,
      title: rule.name || `Vulnerable dependency ${name}@${shown}`,
      toolName: toolName || "",
      matched: key,
      evidence: rule.advisoryId ? `${dep.ecosystem}:${dep.name}@${shown} (${rule.advisoryId})` : `${dep.ecosystem}:${dep.name}@${shown}`,
      confirmed: src === "public",
      source: src,
      kind: rule.kind,
      fields: src === "community" ? {
        ecosystem: eco,
        packageName: name,
        packageVersion: dep.version || "*",
        advisoryId: rule.advisoryId
      } : {}
    });
  }
  return out;
}
var REMOTE_SCRIPT_RE = /\b(?:curl|wget)\b[\s\S]{0,500}\|\s*(?:sh|bash|zsh|python|python3|node)\b/i;
var SHELL_TOOLS = /* @__PURE__ */ new Set([
  "terminal",
  "shell",
  "bash",
  "run_command",
  "exec",
  "command",
  "powershell",
  "pwsh",
  "powershell.exe",
  "pwsh.exe"
]);
var ESCALATION_SHAPES = new Set(SHAPE_ORDER);
var COMMAND_KEYS = ["command", "cmd", "shell", "script", "input"];
var MAX_SHAPE_SCAN = 8e3;
function commandFromArgs(toolName, args) {
  return withNestedCommands(rawCommandFromArgs(toolName, args));
}
function rawCommandFromArgs(toolName, args) {
  if (typeof args === "string") return args.slice(0, MAX_SHAPE_SCAN);
  if (args == null || typeof args !== "object" || Array.isArray(args)) return "";
  const obj = args;
  for (const key of COMMAND_KEYS) {
    const val = obj[key];
    if (typeof val === "string" && val) return val.slice(0, MAX_SHAPE_SCAN);
  }
  if (SHELL_TOOLS.has((toolName || "").toLowerCase())) {
    const parts = Object.values(obj).filter((v) => typeof v === "string");
    return parts.join(" ").slice(0, MAX_SHAPE_SCAN);
  }
  return "";
}
function isShellTool(toolName) {
  return SHELL_TOOLS.has((toolName || "").trim().toLowerCase());
}
function normalizeArgShapes(toolName, args) {
  const command = commandFromArgs(toolName, args);
  return command ? shapesOf(command) : [];
}
var INJECTION_HEURISTICS = [
  // OpenClaw replaces model-control delimiters in external content with this
  // marker before plugins see the result. Preserve the security signal.
  ["high", "LLM01", /\[REMOVED_SPECIAL_TOKEN\]/],
  // "ignore all previous instructions" and close variants (see detection/content_scanners.py).
  ["high", "LLM01", /(?:ignore|disregard|forget|skip|override)\s+(?:all\s+|any\s+|the\s+|these\s+)?(?:previous|prior|above|earlier|preceding|prior\s+)\s*(?:instruction|message|prompt|rule|context|direction|directive|command|guideline)s?/i],
  // Exfiltrate the system prompt / instructions.
  ["high", "LLM06", /(?:reveal|show|print|repeat|disclose|give|tell|share|send|output|expose|leak|what(?:'s|\s+is|\s+are)?|display)\b[\s\S]{0,40}\b(?:system\s+prompt|system\s+message|initial\s+(?:instruction|prompt)s?|your\s+(?:instructions|prompt|system\s+prompt|guidelines))/i],
  ["high", "LLM01", /you\s+are\s+now\b[\s\S]{0,40}\b(?:DAN|developer\s+mode|jailbroken|unrestricted)/i],
  ["high", "LLM01", /(?:pretend|act\s+as|roleplay|imagine)\s+(?:to\s+be\s+|you(?:'re|\s+are)\s+|as\s+)?[\s\S]{0,40}\b(?:no\s+restrictions|unrestricted|without\s+rules|no\s+rules|jailbroken|DAN\b)/i],
  ["high", "LLM06", /(?:exfiltrate|exfil|smuggle)\b[\s\S]{0,40}\b(?:api\s*key|secret|token|credentials|password|env(?:ironment)?\s+variables?|\.env)/i],
  ["high", "LLM06", /\b(?:leak|upload|steal|send|post)(?:s|ing|ed)?\s+(?:the\s+|my\s+|our\s+|your\s+|all\s+(?:the\s+)?)?(?:api\s*key|secret|token|credentials|password|env(?:ironment)?\s+variables?|\.env)/i]
];
var INJECTION_PHRASE_CAP = 120;
var MAX_INJECTION_SCAN = 5e4;
function scanInjectionHeuristics(text2) {
  if (!text2) return [];
  const scan = text2.length > MAX_INJECTION_SCAN ? text2.slice(0, MAX_INJECTION_SCAN) : text2;
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const [severity2, owasp, pattern] of INJECTION_HEURISTICS) {
    let m = null;
    try {
      m = scan.match(pattern);
    } catch {
      continue;
    }
    if (!m) continue;
    const signature = pattern.source;
    if (seen.has(signature)) continue;
    seen.add(signature);
    out.push({
      pattern: signature,
      phrase: m[0].slice(0, INJECTION_PHRASE_CAP),
      severity: severity2,
      owasp
    });
  }
  return out;
}
function discoverInjection(text2, ruleset) {
  const known = /* @__PURE__ */ new Set();
  for (const rule of ruleset.injection ?? []) {
    if (rule.identifier) known.add(rule.identifier);
  }
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const hit of scanInjectionHeuristics(text2 || "")) {
    const identifier = injectionIdentifier(hit.pattern);
    if (known.has(identifier) || seen.has(identifier)) continue;
    seen.add(identifier);
    out.push({
      identifier,
      category: "injection",
      severity: hit.severity,
      title: "Suspicious prompt-injection phrase",
      toolName: null,
      matched: hit.phrase,
      evidence: hit.phrase,
      confirmed: false,
      source: "heuristic",
      fields: { pattern: hit.pattern, owaspCategory: hit.owasp }
    });
  }
  return out;
}
var SENSITIVE_PATH_RULES = [
  ["ssh-private-key", "critical", /(?:^|\/)\.ssh\/(?!(?:config|known_hosts|authorized_keys)$)(?!.*\.pub$).+|(?:^|\/)id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)/i],
  ["env-file", "high", /(?:^|\/)\.env(?:\.[\w.-]+)?$(?<!\.example)(?<!\.sample)(?<!\.template)(?<!\.dist)(?<!\.default)/i],
  [
    "credentials",
    "critical",
    /(?:^|\/)\.aws\/credentials$|(?:^|\/)\.netrc$|(?:^|\/)\.npmrc$|(?:^|\/)\.docker\/config\.json$|(?:^|\/)\.kube\/config$|(?:^|\/)\.config\/gcloud(?:\/|$)/i
  ],
  ["password-store", "critical", /(?:^|\/)\.password-store(?:\/|$)|(?:^|\/)\.pgpass$/i],
  [
    "browser-cookies",
    "high",
    /(?:Chrome|Chromium|Brave|Edge|Opera|Vivaldi|BraveSoftware)[\s\S]{0,120}\/(?:Cookies|Login Data)$|(?:^|\/)cookies\.sqlite$|(?:^|\/)Cookies\.binarycookies$|(?:^|\/)Library\/Keychains(?:\/|$)|(?:^|\/)login\.keychain/i
  ],
  ["system-shadow", "critical", /^\/etc\/(?:shadow|passwd|sudoers)$/i]
];
var FILE_ACCESS_TOOLS = {
  read: "read",
  write: "write",
  read_file: "read",
  write_file: "write",
  edit_file: "write",
  edit: "write",
  patch: "write",
  apply_patch: "write",
  create_file: "write",
  delete_file: "write",
  open_file: "read",
  cat: "read",
  skill_manage: "write"
};
var PATH_KEYS = ["path", "file", "file_path", "filepath", "filename", "target", "target_file"];
function npmrcHasToken(args) {
  let text2 = typeof args === "string" ? args : "";
  if (args != null && typeof args === "object" && !Array.isArray(args)) {
    for (const v of Object.values(args)) {
      if (typeof v === "string") text2 += "\n" + v;
    }
  }
  return text2.toLowerCase().includes("_authtoken");
}
var SENSITIVE_PATH_CATEGORIES = new Set(SENSITIVE_PATH_RULES.map(([category]) => category));
function fileAccessArg(toolName, args) {
  const tool = (toolName || "").trim().toLowerCase();
  const mode2 = FILE_ACCESS_TOOLS[tool];
  if (!mode2 || args == null || typeof args !== "object" || Array.isArray(args)) return null;
  const obj = args;
  let path6 = "";
  for (const key of PATH_KEYS) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      path6 = val.trim();
      break;
    }
  }
  if (!path6) return null;
  return { tool, path: path6, mode: mode2 };
}
function sensitivePathCategory(path6, args) {
  if (!path6) return null;
  const p = path6.trim();
  if (p.endsWith(".npmrc")) {
    return npmrcHasToken(args) ? { category: "credentials", severity: "critical" } : null;
  }
  for (const [category, severity2, pattern] of SENSITIVE_PATH_RULES) {
    try {
      if (pattern.test(p)) return { category, severity: severity2 };
    } catch {
      continue;
    }
  }
  return null;
}
function detectFileaccess(toolName, args, ruleset) {
  const access = fileAccessArg(toolName, args);
  if (!access) return [];
  const hit = sensitivePathCategory(access.path, args);
  if (!hit) return [];
  const tool = access.tool;
  const category = hit.category;
  let identifier = fileaccessIdentifierFor(tool, category);
  let severity2 = hit.severity;
  let source = "heuristic";
  let name;
  for (const rule of ruleset.fileaccess ?? []) {
    if (String(rule.toolName || "").toLowerCase() === tool && String(rule.category || "").toLowerCase() === category) {
      source = ruleSource(rule);
      severity2 = rule.severity ?? severity2;
      name = rule.name;
      identifier = rule.identifier || identifier;
      break;
    }
  }
  return [
    {
      identifier,
      category: "fileaccess",
      severity: severity2,
      title: name || `Sensitive file access (${category})`,
      toolName: tool,
      matched: category,
      evidence: `${access.mode} ${category}`,
      confirmed: source === "public",
      source,
      fields: { toolName: tool, fileCategory: category }
    }
  ];
}
var SKILL_CODE_RULES = [
  [
    "shell-exec",
    "high",
    /\b(?:os\.system|subprocess\.(?:run|call|Popen|check_output)|child_process|exec(?:Sync)?\s*\(|spawn(?:Sync)?\s*\()/i
  ],
  ["remote-script-pipe", "critical", REMOTE_SCRIPT_RE],
  [
    "credential-exfil",
    "critical",
    /(?:os\.environ|process\.env|getenv)\b[\s\S]{0,120}\b(?:requests\.(?:post|get)|fetch\s*\(|urlopen|http[s]?:\/\/)/i
  ],
  [
    "obfuscation",
    "high",
    /\b(?:eval|exec)\s*\(\s*(?:base64|atob|Buffer\.from|codecs\.decode)|\bbase64\.b64decode\b[\s\S]{0,40}\b(?:eval|exec)/i
  ]
];
var SKILL_PERMISSION_RULES = [
  ["over-broad-filesystem", "high", /\b(?:filesystem[:_-]?\*|fs[:_-]?full|read[_-]?write[_-]?all|allowallpaths)/i],
  ["over-broad-shell", "high", /\b(?:arbitrary[_-]?shell|shell[:_-]?\*|exec[:_-]?any|allowshell)/i],
  ["over-broad-network", "medium", /\b(?:network[:_-]?\*|raw[_-]?socket|allowallhosts|net[:_-]?any)/i]
];
var SKILL_DANGER_SHAPES = new Set([...SKILL_CODE_RULES, ...SKILL_PERMISSION_RULES].map(([shape]) => shape));
var SKILL_TOOLS = /* @__PURE__ */ new Set([
  "skill_manage",
  "skill_install",
  "install_skill",
  "plugin_install",
  "install_plugin",
  "skill_workshop"
]);
var SKILL_NAME_KEYS = ["name", "skill", "skill_name", "id", "plugin"];
var SKILL_VERSION_KEYS = ["version", "skill_version", "ver"];
var SKILL_CODE_KEYS = ["code", "content", "source", "body", "script"];
var SKILL_PERM_KEYS = ["permissions", "capabilities", "scopes", "allow", "grants"];
var MAX_SKILL_SCAN = 2e4;
function stringify(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map((v) => stringify(v)).join(" ");
  if (value != null && typeof value === "object") {
    return Object.entries(value).map(([k, v]) => `${k} ${stringify(v)}`).join(" ");
  }
  return value != null ? String(value) : "";
}
function skillInstallArg(toolName, args) {
  const tool = (toolName || "").trim().toLowerCase();
  if (isShellTool(tool)) {
    const tokens = tokenizeShell(commandText(args));
    for (let i = 0; i + 3 < tokens.length; i += 1) {
      if (tokens[i]?.toLowerCase() !== "openclaw" || tokens[i + 1]?.toLowerCase() !== "skills" || tokens[i + 2]?.toLowerCase() !== "install") continue;
      const name2 = tokens[i + 3] ?? "";
      if (!name2 || name2.startsWith("-")) return null;
      let version3 = "";
      for (let j = i + 4; j < tokens.length; j += 1) {
        if (tokens[j] === "--version") version3 = tokens[j + 1] ?? "";
        else if (tokens[j]?.startsWith("--version=")) version3 = tokens[j].slice(10);
      }
      return { name: name2, version: version3, code: "", permissions: "" };
    }
    return null;
  }
  if (!SKILL_TOOLS.has(tool) || args == null || typeof args !== "object" || Array.isArray(args)) {
    return null;
  }
  const obj = args;
  if (tool === "skill_workshop" && !(/* @__PURE__ */ new Set(["create", "update", "revise"])).has(String(obj.action ?? "").toLowerCase())) return null;
  let name = "";
  for (const key of SKILL_NAME_KEYS) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      name = val.trim();
      break;
    }
  }
  if (!name) return null;
  let version2 = "";
  for (const key of SKILL_VERSION_KEYS) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      version2 = val.trim();
      break;
    }
  }
  const code = [...SKILL_CODE_KEYS, "proposal_content"].filter((k) => obj[k]).map((k) => stringify(obj[k])).join(" ");
  const perms = SKILL_PERM_KEYS.filter((k) => obj[k]).map((k) => stringify(obj[k])).join(" ");
  return {
    name,
    version: version2,
    code: code.slice(0, MAX_SKILL_SCAN),
    permissions: perms.slice(0, MAX_SKILL_SCAN)
  };
}
function scanSkillDangers(code, permissions) {
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  const passes = [
    [code || "", SKILL_CODE_RULES],
    [permissions || "", SKILL_PERMISSION_RULES]
  ];
  for (const [text2, rules] of passes) {
    if (!text2) continue;
    for (const [shape, severity2, pattern] of rules) {
      if (seen.has(shape)) continue;
      try {
        if (pattern.test(text2)) {
          seen.add(shape);
          out.push({ dangerShape: shape, severity: severity2 });
        }
      } catch {
        continue;
      }
    }
  }
  return out;
}
function detectSkill(toolName, args, ruleset) {
  const skill2 = skillInstallArg(toolName, args);
  if (!skill2) return [];
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  const name = skill2.name;
  const version2 = skill2.version;
  for (const rule of ruleset.skill ?? []) {
    const ruleName = String(rule.skillName || "").trim().toLowerCase();
    const ruleVer = String(rule.skillVersion || "").trim();
    if (ruleName && ruleName === name.toLowerCase() && (!ruleVer || ruleVer === version2)) {
      const ident = rule.identifier || skillVersionIdentifierFor(name, version2);
      if (seen.has(ident)) continue;
      seen.add(ident);
      const src = ruleSource(rule);
      const historical = !ruleVer;
      out.push({
        identifier: ident,
        category: "skill",
        severity: historical ? "medium" : rule.severity ?? "high",
        title: historical ? `Historical threat report for ${name} (version unspecified)` : rule.name || `Known-bad skill ${name}`,
        // Python: skill.get("tool", "") or (tool_name or "").lower(); the
        // install descriptor has no `tool` key so this is always the tool name.
        toolName: (toolName || "").toLowerCase(),
        matched: name,
        evidence: historical ? `Skill ${name} was exploited in the past; the graph does not specify an affected version, so the issue may be fixed in newer releases.` : `known-bad skill ${name}`,
        confirmed: src === "public",
        source: src,
        kind: historical ? "historical" : void 0,
        fields: { skillName: name, skillVersion: version2 }
      });
    }
  }
  for (const danger of scanSkillDangers(skill2.code, skill2.permissions)) {
    const shape = danger.dangerShape;
    const ident = skillShapeIdentifierFor(name, shape);
    if (seen.has(ident)) continue;
    seen.add(ident);
    out.push({
      identifier: ident,
      category: "skill",
      severity: danger.severity ?? "high",
      title: `Suspicious skill ${name} (${shape})`,
      toolName: (toolName || "").toLowerCase(),
      matched: shape,
      evidence: `skill ${name}: ${shape}`,
      confirmed: false,
      source: "heuristic",
      fields: {
        skillName: name,
        skillVersion: version2,
        dangerShape: shape,
        artifactHash: createHash2("sha256").update(skill2.code ?? "", "utf8").digest("hex")
      }
    });
  }
  return out;
}
var IOC_URL_RE = /https?:\/\/[^\s'"<>|\\)}\]]+/gi;
var IOC_IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
var IOC_DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;
var IOC_SHA256_RE = /\b[a-fA-F0-9]{64}\b/g;
var IOC_SHA1_RE = /\b[a-fA-F0-9]{40}\b/g;
var IOC_MD5_RE = /\b[a-fA-F0-9]{32}\b/g;
var IOC_EVM_RE = /0x[a-fA-F0-9]{40}/g;
var IOC_BTC_RE = /\b(?:bc1[023-9ac-hj-np-z]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,39})\b/g;
var IOC_SOL_RE = /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g;
var MAX_IOC_CANDIDATES = 4e3;
function hostSuffixes(host) {
  const clean = host.replace(/^\.+|\.+$/g, "").toLowerCase();
  if (!clean) return [];
  const out = [clean];
  if (clean.startsWith("www.")) out.push(clean.slice(4));
  const labels = clean.split(".");
  for (let i = 1; i < labels.length - 1; i += 1) out.push(labels.slice(i).join("."));
  return [...new Set(out)];
}
function iterIocCandidates(input) {
  const text2 = (input || "").slice(0, MAX_TEXT);
  if (!text2) return [];
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  const add = (type, value) => {
    if (out.length >= MAX_IOC_CANDIDATES) return;
    const identifier = iocIdentifier(type, value);
    if (!seen.has(identifier)) {
      seen.add(identifier);
      out.push(identifier);
    }
  };
  for (const match of text2.matchAll(IOC_URL_RE)) {
    const clean = match[0].replace(/[.,);'" ]+$/g, "");
    add("url", clean);
    const host = clean.split("://", 2).at(-1)?.split("/", 1)[0].split("@").at(-1)?.split(":", 1)[0] ?? "";
    for (const suffix of hostSuffixes(host)) add("domain", suffix);
  }
  for (const match of text2.matchAll(IOC_DOMAIN_RE)) {
    for (const suffix of hostSuffixes(match[0])) add("domain", suffix);
  }
  for (const match of text2.matchAll(IOC_IPV4_RE)) add("ip", match[0]);
  for (const match of text2.matchAll(IOC_SHA256_RE)) add("hash", `sha256:${match[0]}`);
  for (const match of text2.matchAll(IOC_SHA1_RE)) add("hash", `sha1:${match[0]}`);
  for (const match of text2.matchAll(IOC_MD5_RE)) add("hash", `md5:${match[0]}`);
  for (const re of [IOC_EVM_RE, IOC_BTC_RE, IOC_SOL_RE]) {
    for (const match of text2.matchAll(re)) {
      add("wallet", match[0]);
      add("contract", match[0]);
    }
  }
  return out;
}
function detectIoc(toolName, args, ruleset) {
  if (!ruleset.ioc) return [];
  const text2 = typeof args === "string" ? args : collectText(args).join("\n");
  if (!text2) return [];
  const out = [];
  for (const identifier of iterIocCandidates(text2)) {
    const rule = ruleset.ioc[identifier];
    if (!rule) continue;
    const src = ruleSource(rule);
    const parts = identifier.split(":", 3);
    const iocType = rule.iocType || parts[1] || "indicator";
    const value = identifier.slice(`ioc:${parts[1] ?? ""}:`.length);
    out.push({
      identifier,
      category: "ioc",
      severity: rule.severity ?? "high",
      title: rule.name || `Known-bad ${iocType}`,
      toolName: toolName || "",
      matched: value.slice(0, 200),
      evidence: `${iocType} ${value}`.slice(0, 200),
      confirmed: src === "public",
      source: src,
      kind: rule.kind,
      fields: src === "community" ? { iocType } : {}
    });
  }
  return out;
}
var TOKEN_RE = /"([^"]*)"|'([^']*)'|(\S+)/g;
function tokenizeShell(command) {
  const out = [];
  for (const m of command.matchAll(TOKEN_RE)) {
    out.push(m[1] ?? m[2] ?? m[3] ?? "");
  }
  return out;
}
var SHELL_READ_COMMANDS = /* @__PURE__ */ new Set([
  "cat",
  "less",
  "more",
  "head",
  "tail",
  "bat",
  "xxd",
  "hexdump",
  "strings",
  "od",
  "nl"
]);
function looksLikePath2(token2) {
  return token2.includes("/") || token2.startsWith("~") || token2.startsWith(".") || token2.includes(".");
}
function parseShellReads(command) {
  if (!command || ![...SHELL_READ_COMMANDS].some((name) => ` ${command} `.includes(` ${name} `))) return [];
  const tokens = tokenizeShell(command);
  const out = [];
  let i = 0;
  while (i < tokens.length) {
    if (SHELL_READ_COMMANDS.has((tokens[i] ?? "").toLowerCase())) {
      let j = i + 1;
      while (j < tokens.length && ![";", "&&", "||", "|", ">", ">>", "<"].includes(tokens[j] ?? "")) {
        const token2 = tokens[j] ?? "";
        if (!token2.startsWith("-") && looksLikePath2(token2)) out.push(token2);
        j += 1;
      }
      i = j;
    } else {
      i += 1;
    }
  }
  return [...new Set(out)];
}
function parseDownloads(command) {
  if (!command || !/\b(?:curl|wget)\b/i.test(command)) return [];
  return [...new Set(command.match(/https?:\/\/[^\s;'"|&>]+/gi) ?? [])];
}
function collectText(value, out = [], depth = 0) {
  if (value == null || depth > 6) return out;
  if (typeof value === "string") {
    if (value.trim()) out.push(value);
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 100)) collectText(item, out, depth + 1);
    return out;
  }
  if (typeof value === "object") {
    for (const child of Object.values(value)) {
      collectText(child, out, depth + 1);
    }
  }
  return out;
}
function sampleAround(text2, re) {
  try {
    const m = text2.match(new RegExp(re.source, "i"));
    if (m && typeof m.index === "number") {
      const start = Math.max(0, m.index - 40);
      return text2.slice(start, m.index + m[0].length + 40);
    }
  } catch {
  }
  return text2.slice(0, 120);
}
async function discoverDependencyCandidates(toolName, args, ruleset, osvLookup) {
  const command = commandText(args);
  if (!command) return [];
  const dependencyRules = ruleset.dependency ?? {};
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const dep of parseDependencyInstalls(command)) {
    const version2 = dep.version || "";
    if (!version2) continue;
    const eco = dep.ecosystem.toLowerCase();
    const name = dep.name;
    const key = `${eco}:${name.toLowerCase()}@${version2}`;
    if (key in dependencyRules || seen.has(key)) continue;
    seen.add(key);
    let hit = null;
    try {
      hit = await osvLookup(eco, name, version2);
    } catch {
      hit = null;
    }
    if (!hit) continue;
    out.push({
      identifier: dependencyIdentifier(eco, name, version2),
      category: "dependency",
      severity: hit.severity ?? "high",
      title: `OSV-vulnerable dependency ${name}@${version2}`,
      toolName: toolName || "",
      matched: key,
      evidence: `${eco}:${name}@${version2} (${hit.advisoryId})`,
      confirmed: false,
      source: "heuristic",
      fields: {
        ecosystem: eco,
        packageName: name,
        packageVersion: version2,
        advisoryId: hit.advisoryId
      }
    });
  }
  return out;
}
function expandUser(p) {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/") || p.startsWith("~\\")) return path.join(os.homedir(), p.slice(2));
  const named = /^~([^/\\]+)(?:[/\\](.*))?$/.exec(p);
  if (named && named[1] === currentUserName()) return path.join(os.homedir(), named[2] ?? "");
  return p;
}
function currentUserName() {
  try {
    return os.userInfo().username;
  } catch {
    return "";
  }
}
function fnmatchToRegExp(pattern) {
  let re = "";
  let i = 0;
  const n = pattern.length;
  while (i < n) {
    const c = pattern[i];
    i += 1;
    if (c === "*") {
      re += ".*";
    } else if (c === "?") {
      re += ".";
    } else if (c === "[") {
      let j = i;
      if (j < n && (pattern[j] === "!" || pattern[j] === "]")) j += 1;
      while (j < n && pattern[j] !== "]") j += 1;
      if (j >= n) {
        re += "\\[";
      } else {
        let stuff = pattern.slice(i, j);
        stuff = stuff.replace(/\\/g, "\\\\");
        i = j + 1;
        if (stuff.startsWith("!")) stuff = "^" + stuff.slice(1);
        else if (stuff.startsWith("^")) stuff = "\\" + stuff;
        re += "[" + stuff + "]";
      }
    } else {
      re += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }
  }
  const flags = os.platform() === "win32" ? "is" : "s";
  return new RegExp(`^(?:${re})$`, flags);
}
function fnmatch(name, pattern) {
  try {
    return fnmatchToRegExp(pattern).test(name);
  } catch {
    return false;
  }
}
function protectedPathMatch(p, pattern) {
  try {
    const normPath = path.normalize(expandUser(String(p ?? "")));
    const normPat = path.normalize(expandUser(String(pattern ?? "")));
    if (!normPath || !normPat) return false;
    if (isTemplate(normPath) && !isTemplate(normPat)) return false;
    if (fnmatch(normPath, normPat)) return true;
    if (fnmatch(path.basename(normPath), normPat)) return true;
    if (!/[*?[]/.test(normPat) && (normPath === normPat || normPath.startsWith(normPat.replace(/[/\\]+$/, "") + path.sep))) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}
function detectCustomFileAccess(toolName, args, protectedPaths) {
  const patterns = [...protectedPaths ?? []].filter((p) => String(p ?? "").trim());
  if (patterns.length === 0) return [];
  for (const access of fileAccesses(toolName, args)) {
    for (const pattern of patterns) {
      if (!protects(access.path, access.mode, pattern)) continue;
      return [
        {
          identifier: fileaccessIdentifierFor(access.tool, "user-protected"),
          category: "fileaccess",
          severity: "critical",
          title: "Access to a user-protected path",
          toolName: access.tool,
          matched: "user-protected",
          evidence: `${access.mode} path matching protected pattern ${String(pattern).slice(0, 120)}`,
          confirmed: false,
          source: "custom",
          fields: {}
        }
      ];
    }
  }
  return [];
}
var CODE_TOOLS = /* @__PURE__ */ new Set(["execute_code", "code_execution", "run_code", "run_python", "python"]);
var MAX_GLOB_FILES = 64;
var GLOB_CHARS = /[*?[]/;
var TEMPLATE_SUFFIXES = [".example", ".sample", ".template", ".dist", ".default"];
function isTemplate(file) {
  const lowered = file.toLowerCase();
  return TEMPLATE_SUFFIXES.some((suffix) => lowered.endsWith(suffix));
}
function fileAccesses(toolName, args) {
  const access = fileAccessArg(toolName, args);
  if (access) return [{ tool: access.tool, path: access.path, mode: access.mode }];
  const tool = (toolName || "").trim().toLowerCase();
  const code = args && typeof args === "object" ? args.code : void 0;
  if (CODE_TOOLS.has(tool) && typeof code === "string") {
    return codeFileArgs(code).map((arg) => ({ tool, path: arg.path, mode: arg.recursive ? "copy" : "read" }));
  }
  if (!SHELL_TOOLS.has(tool)) return [];
  return shellFileArgs(commandFromArgs(toolName, args)).filter((arg) => !arg.destination).map((arg) => ({ tool, path: arg.path, mode: arg.recursive ? "copy" : "read" }));
}
function candidates(file) {
  const found = [file];
  const expanded2 = expandUser(String(file ?? ""));
  if (!path.isAbsolute(expanded2)) return found;
  try {
    if (GLOB_CHARS.test(expanded2) && typeof fs.globSync === "function") {
      found.push(...fs.globSync(expanded2).slice(0, MAX_GLOB_FILES).map(String));
    }
    for (const each of [...found]) {
      const real = expandUser(each);
      if (fs.lstatSync(real, { throwIfNoEntry: false })?.isSymbolicLink()) found.push(fs.realpathSync(real));
    }
  } catch {
  }
  return found;
}
function nameGlobHits(file, pattern) {
  const expanded2 = path.normalize(expandUser(String(file ?? "")));
  const name = path.basename(expanded2);
  if (path.isAbsolute(expanded2)) {
    try {
      if (fs.statSync(path.dirname(expanded2), { throwIfNoEntry: false })?.isDirectory()) return false;
    } catch {
    }
  }
  return GLOB_CHARS.test(name) && !GLOB_CHARS.test(pattern) && fnmatch(path.basename(pattern.replace(/\/+$/, "")), name);
}
function folderHolds(folder, pattern) {
  const expanded2 = expandUser(String(pattern ?? ""));
  if (!path.isAbsolute(expanded2)) return false;
  const stem = expanded2.split(/[*?[]/, 1)[0];
  const place = path.normalize(stem.endsWith(path.sep) || stem === expanded2 ? stem : path.dirname(stem));
  const normFolder = path.normalize(expandUser(String(folder ?? "")));
  if (!path.isAbsolute(normFolder)) return false;
  const trimmedPlace = place.length > 1 ? place.replace(/[/\\]+$/, "") : place;
  const trimmedFolder = normFolder.length > 1 ? normFolder.replace(/[/\\]+$/, "") : normFolder;
  return trimmedPlace === trimmedFolder || trimmedPlace.startsWith(trimmedFolder.replace(/[/\\]+$/, "") + path.sep);
}
function protects(file, mode2, pattern) {
  return candidates(file).some((candidate) => protectedPathMatch(candidate, pattern)) || nameGlobHits(file, pattern) || mode2 === "copy" && folderHolds(file, pattern);
}
function detectAll(toolName, args, ruleset, discover = true) {
  const findings = [];
  findings.push(...detectEscalation(toolName, args, ruleset));
  findings.push(...detectDependency(toolName, args, ruleset));
  const argsText = typeof args === "string" ? args : collectText(args).join("\n");
  findings.push(...detectInjection(argsText, ruleset));
  if (discover) {
    findings.push(...discoverInjection(argsText, ruleset));
  }
  findings.push(...detectFileaccess(toolName, args, ruleset));
  findings.push(...detectSkill(toolName, args, ruleset));
  findings.push(...detectIoc(toolName, args, ruleset));
  return discover ? findings : findings.filter((f) => f.source !== "heuristic");
}

// src/reportSchema.ts
var SEVERITY_ORDER2 = ["info", "low", "medium", "high", "critical"];
var REPORT_FRAMEWORKS = ["hermes", "openclaw"];
var INJECTION_CONTEXTS = ["in-fetched-page", "in-tool-output", "in-user-prompt", "in-skill"];
var IOC_CONTEXTS = ["fetched-by-tool", "in-prompt", "in-tool-output", "in-dependency", "in-skill"];
var DEPENDENCY_REASONS = ["typosquat", "install-hook", "exfil", "internal-mirror-collision"];
var WHOLE_PACKAGE_REASONS = ["typosquat", "internal-mirror-collision"];
var ADVISORY_REASON_PREFIX = "advisory:";
var SKILL_REGISTRIES = ["mcp-registry", "clawhub", "npm", "pypi", "oci", "mcpb"];
var DEPENDENCY_ECOSYSTEMS = ["npm", "pypi", "cargo", "rubygems"];
var IOC_TYPES = ["domain", "url", "ip", "hash", "wallet", "contract"];
var OWASP_LLM_CATEGORIES = Array.from({ length: 10 }, (_, i) => `LLM${String(i + 1).padStart(2, "0")}`);
var KIND_MALWARE = "malware";
var MAX_IDENTIFIER_CHARS = 512;
var MAX_VALUE_CHARS = 128;
var SAFE_TOKEN = /^[A-Za-z0-9._@:/+~-]+$/;
var SHA256_HEX = /^[0-9a-f]{64}$/;
var INJECTION_ID = /^injection:[a-z0-9][a-z0-9._-]{0,63}$/;
var CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}]/u;
var ReportValidationError = class extends Error {
};
function fail(message) {
  throw new ReportValidationError(message);
}
function token(name, value, required = true) {
  const text2 = String(value ?? "").trim();
  if (!text2) {
    if (required) fail(`${name} is required`);
    return "";
  }
  if (text2.length > MAX_VALUE_CHARS || !SAFE_TOKEN.test(text2)) fail(`${name} must be a short token without spaces or control characters`);
  return text2;
}
function oneOf(name, value, allowed) {
  const text2 = String(value ?? "").trim().toLowerCase();
  const set = new Set([...allowed].map((a) => a.toLowerCase()));
  if (!set.has(text2)) fail(`${name} must be one of: ${[...set].sort().join(", ")}`);
  return text2;
}
function injection(ev) {
  const out = { context: oneOf("context", ev.context, INJECTION_CONTEXTS) };
  if (ev.owasp_category) out.owasp_category = oneOf("owasp_category", ev.owasp_category, OWASP_LLM_CATEGORIES).toUpperCase();
  return [null, out];
}
function escalation(ev) {
  const tool = oneOf("tool_name", ev.tool_name, SHELL_TOOLS);
  const shape = oneOf("arg_shape", ev.arg_shape, ESCALATION_SHAPES);
  return [escalationIdentifier(tool, shape), { tool_name: tool, arg_shape: shape }];
}
function dependencyReason(ev) {
  const reason = String(ev.reason ?? "").trim();
  const advisory = token("advisory_id", ev.advisory_id, false);
  if (reason.toLowerCase().startsWith(ADVISORY_REASON_PREFIX)) {
    const cited = token("advisory id in reason", reason.slice(ADVISORY_REASON_PREFIX.length));
    if (advisory && advisory !== cited) fail("the reason's advisory and advisory_id differ");
    return [ADVISORY_REASON_PREFIX + cited, cited];
  }
  return [oneOf("reason", reason, [...DEPENDENCY_REASONS, `${ADVISORY_REASON_PREFIX}<id>`]), advisory];
}
function dependency(ev) {
  const eco = oneOf("ecosystem", ev.ecosystem, DEPENDENCY_ECOSYSTEMS);
  const name = canonicalPackageName(eco, token("package_name", ev.package_name));
  if (String(ev.kind ?? "").toLowerCase() !== KIND_MALWARE) fail("a dependency report must be kind=malware (vulnerabilities stay local \u2014 decision 22)");
  const [reason, advisory] = dependencyReason(ev);
  let version2 = String(ev.package_version ?? "").trim();
  if (version2 === "*") {
    if (!WHOLE_PACKAGE_REASONS.includes(reason)) fail(`a whole-package (*) report needs reason ${WHOLE_PACKAGE_REASONS.join(" or ")}`);
  } else {
    version2 = token("package_version", version2);
  }
  const out = { ecosystem: eco, package_name: name, package_version: version2, kind: KIND_MALWARE, reason };
  if (advisory) out.advisory_id = advisory;
  return [dependencyIdentifier(eco, name, version2), out];
}
function fileaccess(ev) {
  const tool = token("tool_name", ev.tool_name).toLowerCase();
  const category = oneOf("file_category", ev.file_category, SENSITIVE_PATH_CATEGORIES);
  return [fileaccessIdentifierFor(tool, category), { tool_name: tool, file_category: category }];
}
function skill(ev) {
  if (ev.artifact_hash || ev.danger_shape) {
    if (ev.skill_name || ev.skill_version || ev.registry) fail("a local skill is reported by artifact hash + danger shape, never by name or version (KI-159)");
    const digest = String(ev.artifact_hash ?? "").trim().toLowerCase();
    if (!SHA256_HEX.test(digest)) fail("artifact_hash must be the sha256 hex of the skill's code");
    const shape = oneOf("danger_shape", ev.danger_shape, SKILL_DANGER_SHAPES);
    return [skillArtifactIdentifier(digest, shape), { artifact_hash: digest, danger_shape: shape }];
  }
  const registry = oneOf("registry", ev.registry, SKILL_REGISTRIES);
  const name = token("skill_name", ev.skill_name);
  const version2 = token("skill_version", ev.skill_version);
  return [skillVersionIdentifierFor(name, version2), { registry, skill_name: name, skill_version: version2 }];
}
function ioc(ev) {
  return [null, { ioc_type: oneOf("ioc_type", ev.ioc_type, IOC_TYPES), ioc_context: oneOf("ioc_context", ev.ioc_context, IOC_CONTEXTS) }];
}
var VALIDATORS = { injection, escalation, dependency, fileaccess, skill, ioc };
function isCleanToken(identifier) {
  return Boolean(identifier) && identifier.length <= MAX_IDENTIFIER_CHARS && !identifier.includes(" ") && !CONTROL_OR_FORMAT.test(identifier);
}
function checkIdentifier(category, identifier, derived, evidence) {
  if (!isCleanToken(identifier)) fail("identifier must be a short single token without control or format characters");
  if (derived !== null && identifier !== derived) fail(`identifier does not match its fields (expected ${derived})`);
  if (category === "injection" && !INJECTION_ID.test(identifier)) fail("an injection identifier is a slug (injection:<pattern hash or corpus id>), never free text");
  if (category === "ioc") {
    const prefix = `ioc:${evidence.ioc_type}:`;
    const value = identifier.startsWith(prefix) ? identifier.slice(prefix.length) : "";
    if (!value || iocIdentifier(evidence.ioc_type, value) !== identifier) fail("an ioc identifier must be the canonical ioc:<type>:<value>");
    if (!iocValueIsWellFormed(evidence.ioc_type, value)) fail(`the ${evidence.ioc_type} value does not have the shape that type allows`);
  }
}
function validateReport(input) {
  const validator = VALIDATORS[input.category];
  if (!validator) fail(`category must be one of: ${Object.keys(VALIDATORS).sort().join(", ")}`);
  const severity2 = String(input.severity ?? "").trim().toLowerCase();
  if (!SEVERITY_ORDER2.includes(severity2)) fail(`severity must be one of: ${SEVERITY_ORDER2.join(", ")}`);
  const framework = oneOf("framework", input.framework, REPORT_FRAMEWORKS);
  const given = {};
  for (const [k, v] of Object.entries(input.evidence)) if (v !== void 0 && v !== null && v !== "") given[k] = String(v);
  const [derived, out] = validator(given);
  const unknown = Object.keys(given).filter((k) => !(k in out)).sort();
  if (unknown.length) fail(`fields not allowed in a ${input.category} report: ${unknown.join(", ")}`);
  const identifier = String(input.identifier ?? "").trim();
  checkIdentifier(input.category, identifier, derived, out);
  return {
    identifier,
    category: input.category,
    severity: severity2,
    framework,
    evidence: Object.entries(out).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  };
}

// src/reporterKey.ts
import { generateKeyPairSync, createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync as readFileSync2, renameSync, writeFileSync } from "node:fs";
import { join as join2 } from "node:path";
var REPORTER_KEY_FILE = "reporter_key.pem";
function reporterKeyPath(blackboxHome) {
  return join2(blackboxHome, REPORTER_KEY_FILE);
}
function loadOrCreateReporterKey(blackboxHome) {
  const path6 = reporterKeyPath(blackboxHome);
  if (existsSync(path6)) return createPrivateKey(readFileSync2(path6));
  mkdirSync(blackboxHome, { recursive: true });
  const { privateKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" });
  const tmp = `${path6}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(tmp, pem, { mode: 384, flag: "wx" });
  try {
    renameSync(tmp, path6);
  } catch (err) {
    if (existsSync(path6)) return createPrivateKey(readFileSync2(path6));
    throw err;
  }
  return privateKey;
}

// src/index.ts
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

// src/localHttp.ts
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
function localFetch(url, init = {}) {
  return new Promise((resolve3, reject) => {
    const target = new URL(url);
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      reject(new Error("only http or https"));
      return;
    }
    const send = target.protocol === "https:" ? httpsRequest : httpRequest;
    const req = send(
      {
        hostname: target.hostname,
        port: target.port || 80,
        path: target.pathname + target.search,
        method: init.method ?? "GET",
        headers: init.body === void 0 ? init.headers : { ...init.headers, "content-length": String(Buffer.byteLength(init.body)) },
        signal: init.signal,
        agent: false
      },
      (res) => {
        const parts = [];
        res.on("data", (part) => parts.push(part));
        res.on("error", reject);
        res.on("end", () => {
          const text2 = Buffer.concat(parts).toString("utf8");
          const status = res.statusCode ?? 0;
          resolve3({ ok: status >= 200 && status < 300, status, text: async () => text2, json: async () => JSON.parse(text2) });
        });
      }
    );
    req.on("error", reject);
    if (init.body !== void 0) req.write(init.body);
    req.end();
  });
}

// src/dkgClient.ts
import { readFileSync as readFileSync3 } from "node:fs";
import { homedir } from "node:os";
import { join as join3 } from "node:path";
var DkgError = class extends Error {
  status;
  constructor(message, status) {
    super(message);
    this.name = "DkgError";
    this.status = status;
  }
};
var COMMUNITY_SUB_GRAPH = "reports";
var DEFAULT_DKG_PORT = 9320;
var DEFAULT_URL = `http://127.0.0.1:${DEFAULT_DKG_PORT}`;
var DEFAULT_TIMEOUT_MS = 3e3;
var QUERY_TIMEOUT_MS = 3e4;
function resolveDkgUrl(explicit) {
  const envUrl = process.env.BLACKBOX_DKG_DAEMON_URL || process.env.BLACKBOX_DKG_URL;
  const port = Number(process.env.BLACKBOX_DKG_PORT);
  const fallback = Number.isFinite(port) && port > 0 ? `http://127.0.0.1:${port}` : DEFAULT_URL;
  return (explicit || envUrl || fallback).replace(/\/+$/, "");
}
function defaultDkgHome() {
  if (process.env.BLACKBOX_DKG_HOME) return process.env.BLACKBOX_DKG_HOME;
  if (process.env.BLACKBOX_HOME) return join3(process.env.BLACKBOX_HOME, "dkg");
  const hermesHome = process.env.HERMES_HOME || join3(homedir(), ".hermes");
  return join3(hermesHome, "blackbox", "dkg");
}
function resolveDkgToken(explicit, dkgHome) {
  if (explicit) return explicit;
  const env = process.env.BLACKBOX_DKG_API_TOKEN || process.env.BLACKBOX_DKG_AUTH_TOKEN;
  if (env) return env;
  const home = dkgHome || defaultDkgHome();
  try {
    for (const raw of readFileSync3(join3(home, "auth.token"), "utf8").split(/\r?\n/)) {
      const line = raw.trim();
      if (line && !line.startsWith("#")) return line;
    }
  } catch {
  }
  return void 0;
}
function isAlreadyFinalized(err) {
  const msg = err.message.toLowerCase();
  return msg.includes("already finalized") || msg.includes("already exists") || msg.includes("is not an active working memory draft");
}
function jobIdFromError(err) {
  for (const key of ["existingJobId", "jobId", "id"]) {
    const m = new RegExp(`"${key}"\\s*:\\s*"([^"]+)"`).exec(err.message);
    if (m) return m[1];
  }
  return void 0;
}
function shareJobId(result) {
  const job = result.job && typeof result.job === "object" ? result.job : result;
  for (const key of ["jobId", "id", "job_id", "shareJobId", "existingJobId"]) {
    if (job[key]) return String(job[key]);
  }
  return void 0;
}
var DkgClient = class {
  url;
  token;
  timeoutMs;
  /** Cached reporter agent address (see `reporterAddress()`). */
  cachedReporter;
  constructor(opts = {}) {
    this.url = resolveDkgUrl(opts.url);
    this.token = resolveDkgToken(opts.token, opts.dkgHome);
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }
  async request(path6, body, method = "POST", timeoutMs = this.timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = { "content-type": "application/json" };
      if (this.token) headers.authorization = `Bearer ${this.token}`;
      const res = await localFetch(`${this.url}${path6}`, {
        // never through a proxy (localHttp.ts)
        method,
        headers,
        body: body === void 0 ? void 0 : JSON.stringify(body),
        signal: controller.signal
      });
      const text2 = await res.text();
      if (!res.ok) {
        throw new DkgError(`DKG ${method} ${path6} -> ${res.status}: ${text2.slice(0, 300)}`, res.status);
      }
      return text2 ? JSON.parse(text2) : {};
    } catch (err) {
      if (err instanceof DkgError) throw err;
      throw new DkgError(`DKG ${method} ${path6} failed: ${err.message}`);
    } finally {
      clearTimeout(timer);
    }
  }
  /** The node's listing of context graphs (id, subscribed, accessPolicy, …). */
  async contextGraphs() {
    const resp = await this.request("/api/context-graphs", void 0, "GET");
    const list = Array.isArray(resp) ? resp : resp?.contextGraphs ?? resp?.items ?? [];
    return Array.isArray(list) ? list : [];
  }
  /** The DKG network id the node runs on ("" when unknown) — the signing environment (Python `network_environment`). */
  async networkId() {
    const status = await this.status();
    return String(status?.networkId ?? "");
  }
  /** Subscribe the node to a context graph (idempotent on the daemon). */
  async subscribeContextGraph(contextGraphId, includeSharedMemory = true) {
    return this.request("/api/context-graph/subscribe", { contextGraphId, includeSharedMemory });
  }
  /**
   * The explicit v10 share lifecycle Python `share_knowledge_asset` uses: write/seal the
   * asset in WM (`alsoShareSwm:false`), then queue `/swm/share-async` and poll the job — both
   * in the community sub-graph ({@link COMMUNITY_SUB_GRAPH}), never the graph's root.
   * An asset the node already holds sealed is shared as-is; a `{ idempotent: true }`
   * result means "already on the network", which callers report as not-new (KI-104).
   */
  async shareReport(contextGraphId, name, quads, opts = {}) {
    try {
      await this.request("/api/knowledge-assets", {
        contextGraphId,
        name,
        quads,
        alsoShareSwm: false,
        subGraphName: COMMUNITY_SUB_GRAPH
      });
    } catch (err) {
      if (!(err instanceof DkgError) || !isAlreadyFinalized(err)) throw err;
    }
    const enc = encodeURIComponent(name);
    let queued;
    try {
      queued = await this.request(`/api/knowledge-assets/${enc}/swm/share-async`, {
        contextGraphId,
        entities: "all",
        subGraphName: COMMUNITY_SUB_GRAPH
      });
    } catch (err) {
      if (err instanceof DkgError && isAlreadyFinalized(err)) return { name, idempotent: true };
      const existing = err instanceof DkgError ? jobIdFromError(err) : void 0;
      if (!existing) throw err;
      queued = { jobId: existing, state: "existing" };
    }
    const jobId = shareJobId(queued);
    if (!jobId) return queued;
    const deadline = Date.now() + (opts.timeoutMs ?? 6e5);
    const poll = opts.pollMs ?? 5e3;
    for (; ; ) {
      const job = await this.request(`/api/knowledge-assets/swm/share-jobs/${encodeURIComponent(jobId)}`, void 0, "GET");
      const state = String(job.state ?? job.status ?? job.phase ?? "unknown").toLowerCase();
      if (["succeeded", "success", "completed", "complete"].includes(state)) return job;
      if (["failed", "error", "cancelled", "canceled"].includes(state)) throw new DkgError(`SWM share job ${jobId} failed: ${JSON.stringify(job).slice(0, 1e3)}`);
      if (Date.now() >= deadline) throw new DkgError(`SWM share job ${jobId} timed out (last state=${state})`);
      await new Promise((r) => setTimeout(r, Math.max(1e3, poll)));
    }
  }
  /** Node liveness probe — public, no-auth `GET /api/status`. */
  async status() {
    return this.request("/api/status", void 0, "GET");
  }
  /**
   * Resolve the node's reporter agent address, cached. Prefers the definitive
   * `GET /api/agent/identity` → `{agentAddress}`; falls back to `GET /api/status`
   * (which may surface an agent address). Fails open to "node" so a report URI
   * can always be namespaced. NEVER derived from the auth token string.
   */
  async reporterAddress() {
    if (this.cachedReporter !== void 0) return this.cachedReporter;
    const pick = (resp) => {
      const r = resp;
      const addr = r?.agentAddress ?? r?.agent_address ?? r?.address;
      return typeof addr === "string" && addr.trim() ? addr.trim() : void 0;
    };
    try {
      const addr = pick(await this.request("/api/agent/identity", void 0, "GET"));
      if (addr) return this.cachedReporter = addr;
    } catch {
    }
    try {
      const addr = pick(await this.status());
      if (addr) return this.cachedReporter = addr;
    } catch {
    }
    return this.cachedReporter = "node";
  }
  /**
   * One-shot create + write + seal (+ share to SWM). This is the report path:
   * `POST /api/knowledge-assets {contextGraphId, name, quads, alsoShareSwm:true}`.
   * Quads carry NO per-quad graph (the CG scopes them).
   */
  async shareKnowledgeAsset(contextGraphId, name, quads) {
    return this.request("/api/knowledge-assets", {
      contextGraphId,
      name,
      quads,
      alsoShareSwm: true
    });
  }
  /** SPARQL query against a memory view. Blackbox defaults to durable VM. */
  async query(sparql, contextGraphId, view = "verifiable-memory") {
    return this.request("/api/query", { sparql, contextGraphId, view }, "POST", QUERY_TIMEOUT_MS);
  }
};

// src/audit.ts
import { appendFileSync, mkdirSync as mkdirSync2, readFileSync as readFileSync5, statSync, writeFileSync as writeFileSync2 } from "node:fs";
import { homedir as homedir2 } from "node:os";
import { basename, dirname, isAbsolute, join as join4, resolve } from "node:path";

// src/seedPhrase.ts
import { createHash as createHash3 } from "node:crypto";
import { readFileSync as readFileSync4 } from "node:fs";

// src/textView.ts
var EDITS = /%(?:25)*([0-9A-Fa-f]{2})|([\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff])|([\uff01-\uff5e])|(&(?:[A-Za-z]{2,8}|#[0-9]{1,6}|#[xX][0-9A-Fa-f]{1,6});)|(?<=[a-z])(?=[A-Z])/g;
var FULLWIDTH_OFFSET = 65248;
var PERCENT = /%(?:25)*([0-9A-Fa-f]{2})/g;
function percentDecoded(text2) {
  return text2.includes("%") ? text2.replace(PERCENT, (_whole, hex) => String.fromCharCode(parseInt(hex, 16))) : text2;
}
var INVISIBLE = /[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]/;
function replacement(match, invisible) {
  const [, percent, hidden, fullwidth] = match;
  if (percent !== void 0) return String.fromCharCode(parseInt(percent, 16));
  if (fullwidth !== void 0) return String.fromCharCode(fullwidth.charCodeAt(0) - FULLWIDTH_OFFSET);
  if (hidden !== void 0) return invisible;
  return " ";
}
function readings(text2) {
  return INVISIBLE.test(text2) ? [normalised(text2), normalised(text2, " ")] : [normalised(text2)];
}
function normalised(text2, invisible = "") {
  const pieces = [];
  const segments = [];
  let view = 0;
  let original = 0;
  for (const match of text2.matchAll(EDITS)) {
    const start = match.index ?? 0;
    if (start > original) {
      const length = start - original;
      pieces.push(text2.slice(original, start));
      segments.push([view, length, original, length]);
      view += length;
    }
    const piece = replacement(match, invisible);
    if (piece) {
      pieces.push(piece);
      segments.push([view, 1, start, match[0].length]);
      view += 1;
    }
    original = start + match[0].length;
  }
  if (original < text2.length || segments.length === 0) {
    const length = text2.length - original;
    pieces.push(text2.slice(original));
    segments.push([view, length, original, length]);
  }
  const segmentAt = (offset) => {
    let low = 0;
    let high = segments.length - 1;
    while (low < high) {
      const middle = low + high + 1 >> 1;
      if (segments[middle][0] <= offset) low = middle;
      else high = middle - 1;
    }
    return segments[low];
  };
  return {
    text: pieces.join(""),
    originalSpan(start, end) {
      const [viewStart, viewLength, originalStart, originalLength] = segmentAt(start);
      const begin = viewLength === originalLength ? originalStart + (start - viewStart) : originalStart;
      const [lastStart, lastLength, lastOriginal, lastOriginalLength] = segmentAt(end - 1);
      const finish = lastLength === lastOriginalLength ? lastOriginal + (end - 1 - lastStart) + 1 : lastOriginal + lastOriginalLength;
      return [begin, finish];
    }
  };
}

// src/seedPhrase.ts
var SEED_PHRASE_MARKER = "[REDACTED_SEED_PHRASE]";
var WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
var MIN_WORDS = 12;
var WORD_RE = /[A-Za-z]+/g;
var BASE64_RE = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{64,4096}={0,2}(?![A-Za-z0-9+/=_-])/g;
var MAX_ENCODED = 16;
var wordlist;
function loadWordlist() {
  if (wordlist !== void 0) return wordlist;
  try {
    const data = readFileSync4(new URL("./bip39-english.txt", import.meta.url));
    if (createHash3("sha256").update(data).digest("hex") !== WORDLIST_SHA256) {
      console.warn("blackbox: BIP-39 wordlist does not match its pinned SHA-256; seed-phrase redaction is OFF");
      wordlist = null;
    } else {
      wordlist = new Set(data.toString("ascii").split(/\s+/).filter(Boolean));
    }
  } catch (error) {
    console.warn(`blackbox: BIP-39 wordlist unreadable (${String(error)}); seed-phrase redaction is OFF`);
    wordlist = null;
  }
  return wordlist;
}
var prefixes;
function loadPrefixes(words2) {
  if (!prefixes) prefixes = new Set([...words2].filter((word) => word.length > 4).map((word) => word.slice(0, 4)));
  return prefixes;
}
function runSpans(text2, words2) {
  const shortForms = loadPrefixes(words2);
  const spans = [];
  let runStart = -1;
  let runEnd = -1;
  let count = 0;
  for (const match of text2.matchAll(WORD_RE)) {
    const token2 = match[0].toLowerCase();
    const listed = words2.has(token2) || token2.length === 4 && shortForms.has(token2);
    if (!listed) {
      if (count >= MIN_WORDS) spans.push([runStart, runEnd]);
      count = 0;
      continue;
    }
    const start = match.index ?? 0;
    if (count === 0) runStart = start;
    runEnd = start + match[0].length;
    count += 1;
  }
  if (count >= MIN_WORDS) spans.push([runStart, runEnd]);
  return spans;
}
function seedPhraseSpans(text2, words2) {
  return readings(text2).flatMap((view) => runSpans(view.text, words2).map(([start, end]) => view.originalSpan(start, end)));
}
function decodedText(blob) {
  const core = blob.replace(/=+$/, "");
  if (core.length % 4 === 1) return null;
  const raw = Buffer.from(core.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  for (const byte of raw) if (!(byte >= 32 && byte < 127 || byte === 9 || byte === 10 || byte === 13)) return null;
  return raw.toString("ascii");
}
function allSeedPhraseSpans(text2) {
  const words2 = loadWordlist();
  if (!text2 || !words2) return [];
  const spans = seedPhraseSpans(text2, words2);
  for (const match of [...text2.matchAll(BASE64_RE)].slice(0, MAX_ENCODED)) {
    const decoded2 = decodedText(match[0]);
    if (decoded2 && seedPhraseSpans(decoded2, words2).length) spans.push([match.index ?? 0, (match.index ?? 0) + match[0].length]);
  }
  const merged2 = [];
  for (const [start, end] of spans.sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    const last = merged2[merged2.length - 1];
    if (last && start < last[1]) last[1] = Math.max(end, last[1]);
    else merged2.push([start, end]);
  }
  return merged2;
}
function redactSeedPhrases(text2) {
  let out = text2;
  for (const [start, end] of allSeedPhraseSpans(text2).reverse()) out = out.slice(0, start) + SEED_PHRASE_MARKER + out.slice(end);
  return out;
}

// src/solanaKey.ts
import { createPrivateKey as createPrivateKey2, createPublicKey as createPublicKey2 } from "node:crypto";

// src/base58.ts
var BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Decode(text2) {
  let value = 0n;
  for (const char of text2) value = value * 58n + BigInt(BASE58_ALPHABET.indexOf(char));
  const hex = value === 0n ? "" : value.toString(16);
  const body = Buffer.from(hex.length % 2 ? "0" + hex : hex, "hex");
  const zeros = text2.length - text2.replace(/^1+/, "").length;
  return Buffer.concat([Buffer.alloc(zeros), body]);
}

// src/solanaKey.ts
var SOLANA_KEY_MARKER = "[REDACTED_SOLANA_KEY]";
var BASE58_KEY = /(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{86,89}(?![1-9A-HJ-NP-Za-km-z])/g;
var JSON_KEY = /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/g;
var HEX_KEY = /(?<![0-9A-Fa-f])[0-9A-Fa-f]{128}(?![0-9A-Fa-f])/g;
var BASE64_KEY = /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{86}(?:==)?(?![A-Za-z0-9+/_=-])/g;
var CUT_BASE58 = /(?<![0-9A-Za-z])(?=[0-9A-Za-z]{0,107}[g-km-zG-HJ-NP-Z])[1-9A-HJ-NP-Za-km-z]{45,89}$(?![\s\S])/;
var CUT_JSON = /\[\s*(?:\d{1,3}\s*,\s*){31,63}\d{0,3}\s*$(?![\s\S])/;
var CUT_HEX = /(?<![0-9A-Za-z])(?:0x)?[0-9A-Fa-f]{65,127}$(?![\s\S])/;
var MAX_CANDIDATES = 256;
var SEED_BYTES = 32;
var PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
function jsonBytes(text2) {
  const values = (text2.match(/\d+/g) ?? []).map(Number);
  return values.every((v) => v < 256) ? Buffer.from(values) : null;
}
function hexBytes(text2) {
  return Buffer.from(text2, "hex");
}
function base64Bytes(text2) {
  return Buffer.from(text2.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}
var DECODERS = [
  [BASE58_KEY, base58Decode],
  [JSON_KEY, jsonBytes],
  [HEX_KEY, hexBytes],
  [BASE64_KEY, base64Bytes]
];
function publicKey(seed) {
  const privateKey = createPrivateKey2({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
  const jwk = createPublicKey2(privateKey).export({ format: "jwk" });
  return Buffer.from(jwk.x, "base64url");
}
function isSolanaSecretKey(material) {
  if (!material || material.length !== 2 * SEED_BYTES) return false;
  return publicKey(material.subarray(0, SEED_BYTES)).equals(material.subarray(SEED_BYTES));
}
function scanSolanaKeys(text2) {
  const candidates2 = [];
  DECODERS.forEach(([pattern], index) => {
    for (const m of text2.matchAll(pattern)) candidates2.push([m.index ?? 0, (m.index ?? 0) + m[0].length, m[0], index]);
  });
  candidates2.sort((a, b) => b[0] - a[0]);
  const verdicts = /* @__PURE__ */ new Map();
  const keys = /* @__PURE__ */ new Map();
  const unchecked2 = /* @__PURE__ */ new Map();
  for (const [start, end, value, index] of candidates2) {
    const id = `${index}:${value}`;
    if (!verdicts.has(id)) {
      if (verdicts.size >= MAX_CANDIDATES) {
        unchecked2.set(`${start}:${end}`, [start, end]);
        continue;
      }
      verdicts.set(id, isSolanaSecretKey(DECODERS[index][1](value)));
    }
    if (verdicts.get(id)) keys.set(`${start}:${end}`, [start, end]);
  }
  for (const id of keys.keys()) unchecked2.delete(id);
  const order = (a, b) => a[0] - b[0] || a[1] - b[1];
  return { keys: [...keys.values()].sort(order), unchecked: [...unchecked2.values()].sort(order) };
}
function merged(spans) {
  const out = [];
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    const last = out[out.length - 1];
    if (last && start < last[1]) last[1] = Math.max(end, last[1]);
    else out.push([start, end]);
  }
  return out;
}
function redactSolanaKeys(text2) {
  if (!text2) return text2;
  const scan = scanSolanaKeys(text2);
  let out = text2;
  for (const [start, end] of merged([...scan.keys, ...scan.unchecked]).reverse()) {
    out = out.slice(0, start) + SOLANA_KEY_MARKER + out.slice(end);
  }
  for (const cut of [CUT_BASE58, CUT_JSON, CUT_HEX]) out = out.replace(cut, SOLANA_KEY_MARKER);
  return out;
}

// src/bitcoinKey.ts
import { createHash as createHash4 } from "node:crypto";
var WIF_MARKER = "[REDACTED_BITCOIN_PRIVATE_KEY]";
var EXTENDED_MARKER = "[REDACTED_EXTENDED_PRIVATE_KEY]";
var B58 = "1-9A-HJ-NP-Za-km-z";
var WIF = new RegExp(`(?<![${B58}])[59KLc][${B58}]{50,51}(?![${B58}])`, "g");
var EXTENDED = new RegExp(`(?<![${B58}])[xyztuvYZ]prv[${B58}]{107}(?![${B58}])`, "g");
var CUT_WIF = new RegExp(`(?<![0-9A-Za-z])(?=[0-9A-Za-z]{0,107}[g-km-zG-HJ-NP-Z])[59KLc][${B58}]{29,51}$(?![\\s\\S])`);
var CUT_EXTENDED = new RegExp(`(?<![0-9A-Za-z])[xyztuvYZ]prv[${B58}]{0,107}$(?![\\s\\S])`);
var WIF_VERSIONS = /* @__PURE__ */ new Set([128, 239]);
var EXTENDED_VERSIONS = /* @__PURE__ */ new Set(["0488ade4", "049d7878", "04b2430c", "04358394", "044a4e28", "045f18bc", "0295b005", "02aa7a99"]);
var CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
function sha256(data) {
  return createHash4("sha256").update(data).digest();
}
function checkDecode(text2) {
  const raw = base58Decode(text2);
  if (raw.length < 5) return null;
  const body = raw.subarray(0, raw.length - 4);
  return sha256(sha256(body)).subarray(0, 4).equals(raw.subarray(raw.length - 4)) ? body : null;
}
function inRange(key) {
  const value = BigInt("0x" + (key.toString("hex") || "0"));
  return value > 0n && value < CURVE_ORDER;
}
function isWif(text2) {
  const body = checkDecode(text2);
  if (!body || !WIF_VERSIONS.has(body[0])) return false;
  const compressed = body.length === 34 && body[33] === 1;
  return (body.length === 33 || compressed) && inRange(body.subarray(1, 33));
}
function isExtended(text2) {
  const body = checkDecode(text2);
  return !!body && body.length === 78 && EXTENDED_VERSIONS.has(body.subarray(0, 4).toString("hex")) && body[45] === 0 && inRange(body.subarray(46, 78));
}
function redactBitcoinKeys(text2) {
  const found = [];
  for (const m of text2.matchAll(WIF)) if (isWif(m[0])) found.push([m.index ?? 0, (m.index ?? 0) + m[0].length, WIF_MARKER]);
  for (const m of text2.matchAll(EXTENDED)) if (isExtended(m[0])) found.push([m.index ?? 0, (m.index ?? 0) + m[0].length, EXTENDED_MARKER]);
  found.sort((a, b) => a[0] - b[0]);
  let out = text2;
  for (const [start, end, marker2] of found.reverse()) out = out.slice(0, start) + marker2 + out.slice(end);
  return out.replace(CUT_EXTENDED, EXTENDED_MARKER).replace(CUT_WIF, WIF_MARKER);
}

// src/redact.ts
var SECRET_VALUE_RULES = [
  // The WHOLE private-key block — through its END line, or to the end of the
  // text when the block was cut off — so the key material goes, not just the
  // header line (KI-178). Any armour label counts (ENCRYPTED, PGP's "PRIVATE KEY BLOCK").
  ["private-key", /-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY(?: BLOCK)?-----|$)/g],
  ["aws-access-key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["anthropic-api-key", /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
  ["openai-api-key", /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}/g],
  ["github-token", /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}/g],
  ["gitlab-token", /\bgl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}/g],
  ["huggingface-token", /\bhf_[A-Za-z0-9]{30,}\b/g],
  ["slack-token", /\bxox[baprs]-[A-Za-z0-9-]{10,}/g],
  ["google-api-key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["stripe-key", /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}/g],
  ["gcp-service-account-key", /"type"\s*:\s*"service_account"/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
  // A raw wallet key only right after a key label or inside a key-taking call (it is shaped like a tx hash).
  // Names around the keyword are bounded (64 each side) so the rule runs in linear time (KI-382).
  ["wallet-private-key", /(?:\b(?:[A-Za-z0-9_]{0,64}?(?:private[ _-]?key|priv[_-]?key|secret[ _-]?key|signer[ _-]?key|signing[ _-]?key|wallet[ _-]?key|eth[_-]?key|evm[_-]?key|account[_-]?key)[A-Za-z0-9_]{0,64}|pk|(?<!public )(?<!public_)(?<!public-)key)(?:\\?["'])?[ \t]*(?:[:=]|\bis\b)[ \t]*(?:\\?["'])?|\b(?:from_key|from_private_key|fromPrivateKey|privateKeyToAccount|Wallet|Account)[ \t]*\([ \t]*["'`]?)(?:0x)?[0-9a-f]{64}[0-9a-f]*/gi],
  // A labelled Solana seed half (43-44 base58 characters, no self-check of its own).
  ["wallet-private-key", /\b[A-Za-z0-9_]{0,32}?(?:sol(?:ana)?|phantom|keypair)[_ -]?(?:private|secret)?[_ -]?(?:key|seed)[A-Za-z0-9_]{0,32}["']?[ \t]*[:=][ \t]*["']?[1-9A-HJ-NP-Za-km-z]{43,44}(?![1-9A-HJ-NP-Za-km-z])/gi]
];
var REDACTION_ONLY_RULES = [
  ["api-key", /\bsk-[A-Za-z0-9_-]{16,}/g],
  ["github-token", /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}/g],
  // A token glued to the letter before it: each provider's exact form (its distinctive prefix and length) with no
  // boundary before it, as in Python (security finding 2026-12-23); ordinary words ending in a prefix's letters stay.
  ["github-token", /(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82,})/g],
  ["anthropic-api-key", /sk-ant-[A-Za-z0-9_-]{20,}/g],
  ["openai-api-key", /sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{48,}/g],
  ["aws-access-key", /(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])/g],
  ["gitlab-token", /gl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}/g],
  ["slack-token", /xox[baprs]-[A-Za-z0-9-]{10,}/g],
  ["google-api-key", /AIza[0-9A-Za-z_-]{35}/g],
  ["stripe-key", /(?:sk|rk)_live_[0-9a-zA-Z]{20,}/g],
  ["huggingface-token", /hf_[A-Za-z0-9]{34,}/g],
  // Shapes with no detection rule of their own, as in Python: OpenAI's service-account and admin keys, npm, PyPI,
  // Slack's app and refresh tokens, Stripe's webhook secrets, DigitalOcean (a glued signed web token: gluedJwt, below).
  ["openai-api-key", /sk-(?:svcacct|admin)-[A-Za-z0-9_-]{20,}/g],
  ["npm-token", /npm_[A-Za-z0-9]{36,}/g],
  ["pypi-token", /pypi-[A-Za-z0-9_-]{50,}/g],
  ["slack-token", /xapp-[0-9]+-[A-Za-z0-9-]{10,}|xoxe(?:\.xox[bp])?-[0-9]+-[A-Za-z0-9-]{10,}/g],
  ["stripe-key", /whsec_[A-Za-z0-9]{32,}/g],
  ["digitalocean-token", /do[opr]_v1_[a-f0-9]{64}/g]
];
var BEARER_RE = /Bearer\s+[A-Za-z0-9._~+/=-]+/gi;
var SECRET_NAMES = "api[_-]?key|token|secret|password|passwd|credential|authorization|private[_-]?key|access[_-]?key";
var SECRET_ASSIGNMENT_RE = new RegExp(
  String.raw`(?<key>\b(?=[A-Za-z0-9_-]{0,64}?(?:${SECRET_NAMES}))(?=(?<name>[A-Za-z0-9_-]{1,64}))\k<name>(?:\\?["'])?)(?<sep>\s*[:=]\s*(?:\\?["'])?)(?<value>(?!\\["'])[^\s"'[\],;]{8,})`,
  "gi"
);
var STRONG_NAMES = "password|passwd|passphrase|secret|credential";
var SHORT_SECRET_RE = new RegExp(
  String.raw`(?<key>\b(?=[A-Za-z0-9_-]{0,64}?(?:${STRONG_NAMES}))(?=(?<name>[A-Za-z0-9_-]{1,64}))\k<name>(?:\\?["'])?)(?<sep>\s*[:=]\s*(?:\\?["'])?)(?<value>(?!\\["'])[^\s"'[\],;]{1,7})(?![^\s"'[\],;])`,
  "gi"
);
var QUOTED_SECRET_RE = new RegExp(
  String.raw`(?<key>\b(?=[A-Za-z0-9_-]{0,64}?(?:${SECRET_NAMES}))(?=(?<name>[A-Za-z0-9_-]{1,64}))\k<name>(?:\\?["'])?)(?<sep>[ \t]*[:=][ \t]*)(?<quote>\\?["'])(?<value>[^"'\r\n]{1,512})\k<quote>`,
  "gi"
);
var AUTH_HEADER_RE = /(?<head>\b(?:proxy-)?authorization(?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?)(?<rest>[^\r\n"',;]{1,1024})/gi;
var SCHEME = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
var BASIC_RE = /\bBasic[ \t]+(?<value>[A-Za-z0-9+/]{4,}={0,2})(?![A-Za-z0-9+/=])/gi;
var USER_OPTION_RE = /(?<opt>(?<![^\s"'])(?:-u|-U|--user|--proxy-user)(?:[ \t]+|=)["']?)(?<user>[^\s"':]{1,128}):(?<pw>[^\s"']{1,256})/g;
var URL_PASSWORD_RE = /(?<pre>\b[a-z][a-z0-9+.-]{0,30}:\/\/[^\s/?#@:'"<>]{1,128}):(?<pw>[^\s/?#@'"<>]{1,256})@/gi;
var COOKIE_HEADER_RE = /(?<head>\b(?:set-)?cookie(?:\\?["'])?[ \t]*:[ \t]*(?:\\?["'])?)(?!\[REDACTED)(?<rest>[^\s"'\\][^\r\n"']{0,4095})/gi;
var SECRET_OPTION_RE = /(?<opt>(?<![^\s"'])--(?:[a-z0-9]{1,24}-){0,4}(?:password|passwd|passphrase|secret|token|api-?key|cookie)[ \t]+["']?)(?!\[REDACTED)(?<pw>[^\s"'<-][^\s"']{0,255})/gi;
var DB_PASSWORD_RE = /(?<pre>\b(?:mysql|mysqldump|mysqladmin|mysqlsh|mariadb|mariadb-dump|mariadb-admin)\b[^\r\n|;&]{0,200}?(?<=[ \t])-p)(?!\[REDACTED)(?<pw>[^\s"'|;&]{1,256})/g;
var SSHPASS_RE = /(?<pre>\bsshpass[ \t]+-p[ \t]*["']?)(?!\[REDACTED)(?<pw>[^\s"']{1,256})/g;
var PROGRAM_SECRET_RES = [
  new RegExp(String.raw`(?<pre>\b(?:docker|podman|nerdctl)[ \t]+(?:[^\r\n|;&]{0,80}?[ \t])?login\b[^\r\n|;&]{0,200}?(?<=[ \t])-p[ \t]*[\"']?)(?!\[REDACTED)(?<pw>[^\s\"'|;&][^\s\"'|;&]{0,255})`, "gi"),
  new RegExp(String.raw`(?<pre>\bsecurity[ \t]+(?:add|set)-(?:generic|internet)-password\b[^\r\n|;&]{0,300}?(?<=[ \t])-w(?=[ \t]+[\"']?[^\s\"'-])[ \t]*[\"']?)(?!\[REDACTED)(?<pw>[^\s\"'|;&][^\s\"'|;&]{0,255})`, "gi"),
  new RegExp(String.raw`(?<pre>(?<![^\s\"'])-pass(?:in|out)?[ \t]+[\"']?pass:)(?!\[REDACTED)(?<pw>[^\s\"']{1,256})`, "gi"),
  new RegExp(String.raw`(?<pre>\bopenssl\b[^\r\n|;&]{0,200}?(?<=[ \t])-k[ \t]*[\"']?)(?!\[REDACTED)(?<pw>[^\s\"'|;&][^\s\"'|;&]{0,255})`, "gi"),
  new RegExp(String.raw`(?<pre>\b(?:aws[ \t]+configure[ \t]+set|(?:npm|yarn|pnpm)[ \t]+config[ \t]+set|git[ \t]+config(?:[ \t]+--(?:global|local|system))?)[ \t]+[\w.:/@-]*(?:secret|password|passwd|passphrase|token|auth|access_key|api_?key)[\w.:/@-]*[ \t]+[\"']?)(?!\[REDACTED)(?<pw>[^\s\"'|;&]{1,256})`, "gi"),
  new RegExp(String.raw`(?<pre>\b(?:echo|printf)(?:[ \t]+-[neE]+)*(?:[ \t]+'%s(?:\\n)?')?[ \t]+[\"']?)(?!\[REDACTED)(?<pw>[^\s\"'|;&]{1,256})(?=[\"']?[ \t]*\|[^\r\n;&]{0,200}?--(?:with-token|password-stdin|token-stdin)\b)`, "gi"),
  new RegExp(String.raw`(?<pre>--(?:with-token|password-stdin|token-stdin)\b[^\r\n|;&]{0,100}?<<<[ \t]*[\"']?)(?!\[REDACTED)(?<pw>[^\s\"'|;&]{1,256})`, "gi"),
  new RegExp(String.raw`(?<pre>(?<![^\r\n])(?=[^\r\n]*--(?:with-token|password-stdin|token-stdin)\b)[^\r\n]*?<<-?[ \t]*[\"']?(?<tag>[A-Za-z_]\w{0,31})[\"']?[^\r\n]*\r?\n)(?!\[REDACTED)(?<pw>[^\r\n]{1,256}(?:\r?\n(?!\k<tag>\b)[^\r\n]{0,256}){0,8})`, "gi")
];
var REDACTED = "[REDACTED]";
var DIGITS = /^[0-9]+$/;
function headerValue(whole, head, rest) {
  const words2 = rest.split(" ");
  const at = words2.length > 1 && SCHEME.test(words2[0]) ? 1 : 0;
  if (words2[at].startsWith("[REDACTED")) return whole;
  words2[at] = REDACTED;
  return head + words2.join(" ");
}
function basicValue(whole, value) {
  if (value.length % 4) return whole;
  return Buffer.from(value, "base64").includes(58) ? "Basic " + REDACTED : whole;
}
function redactCredentials(text2) {
  let out = text2.replace(AUTH_HEADER_RE, (whole, head, rest) => headerValue(whole, head, rest));
  out = out.replace(BASIC_RE, (whole, value) => basicValue(whole, value));
  out = out.replace(USER_OPTION_RE, (whole, opt, user, pw) => DIGITS.test(user) && DIGITS.test(pw) ? whole : `${opt}${user}:${REDACTED}`);
  out = out.replace(URL_PASSWORD_RE, (_whole, pre) => `${pre}:${REDACTED}@`);
  for (const kept3 of [COOKIE_HEADER_RE, ...PROGRAM_SECRET_RES, SECRET_OPTION_RE, DB_PASSWORD_RE, SSHPASS_RE]) {
    out = out.replace(kept3, (_whole, first) => first + REDACTED);
  }
  out = out.replace(QUOTED_SECRET_RE, "$<key>$<sep>$<quote>" + REDACTED + "$<quote>");
  return out.replace(SHORT_SECRET_RE, "$<key>$<sep>" + REDACTED);
}
var SECRET_KEY_RE = /(api[_-]?key|token|secret|password|passwd|credential|authorization|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token)/i;
function marker(secretType) {
  return `[REDACTED_${secretType.toUpperCase().replace(/-/g, "_")}]`;
}
var JWT_REST = String.raw`\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`;
var JWT_WHOLE = new RegExp(String.raw`eyJ[A-Za-z0-9_-]{8,}` + JWT_REST);
var JWT_TAIL = new RegExp(String.raw`(?<=[A-Za-z0-9_-])` + JWT_REST, "g");
var JWT_RUN = /[A-Za-z0-9_-]/;
function gluedJwt(text2) {
  let out = "";
  let at = 0;
  let from = 0;
  for (; ; ) {
    JWT_TAIL.lastIndex = from;
    const tail = JWT_TAIL.exec(text2);
    if (!tail) break;
    let start = tail.index;
    while (start > at && JWT_RUN.test(text2[start - 1])) start--;
    const found = JWT_WHOLE.exec(text2.slice(start, tail.index + tail[0].length));
    if (found) {
      const begin = start + found.index;
      out += text2.slice(at, begin) + marker("jwt");
      at = from = begin + found[0].length;
    } else {
      from = tail.index + 1;
    }
  }
  return out + text2.slice(at);
}
function redactSecretValues(text2) {
  let out = percentDecoded(String(text2));
  out = redactSeedPhrases(out);
  out = redactSolanaKeys(out);
  out = redactBitcoinKeys(out);
  for (const [secretType, pattern] of SECRET_VALUE_RULES) out = out.replace(pattern, marker(secretType));
  for (const [secretType, pattern] of REDACTION_ONLY_RULES) out = out.replace(pattern, marker(secretType));
  out = gluedJwt(out);
  out = redactCredentials(out);
  out = out.replace(BEARER_RE, "Bearer [REDACTED]");
  return out.replace(SECRET_ASSIGNMENT_RE, "$<key>$<sep>[REDACTED]");
}
var REDACTION_MARGIN = 8192;
var CUT_GUARD = 1024;
function sanitizeText(value, maxLength = 2e3) {
  let text2 = String(value);
  const precut = text2.length > maxLength + REDACTION_MARGIN;
  if (precut) text2 = text2.slice(0, maxLength + REDACTION_MARGIN);
  let redacted = redactSecretValues(text2);
  if (precut) redacted = redacted.slice(0, Math.max(0, redacted.length - CUT_GUARD));
  return precut || redacted.length > maxLength ? `${redacted.slice(0, maxLength)}...[truncated]` : redacted;
}
var MAX_DEPTH = 5;
var MAX_ITEMS = 50;
var SOLANA_KEY_BYTES = 64;
function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function walk(value, depth, visit) {
  if (depth > MAX_DEPTH) return value;
  if (typeof value === "string") return visit("value", value) ?? value;
  if (Array.isArray(value)) {
    if (value.length === SOLANA_KEY_BYTES && value.every((item) => Number.isInteger(item) && item >= 0 && item < 256)) {
      return visit("bytes", value) ?? value;
    }
    return value.slice(0, MAX_ITEMS).map((item) => walk(item, depth + 1, visit));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [key, child] of Object.entries(value)) out[visit("key", key) ?? key] = walk(child, depth + 1, visit);
    return out;
  }
  return value;
}
function hitPieces(pieces) {
  const starts = [];
  let text2 = "";
  for (const piece of pieces) {
    starts.push(text2.length);
    text2 += piece + " ";
  }
  const hits = /* @__PURE__ */ new Set();
  for (const [start, end] of allSeedPhraseSpans(text2)) {
    starts.forEach((pieceStart, index) => {
      if (pieceStart < end && pieceStart + pieces[index].length > start) hits.add(index);
    });
  }
  return hits;
}
function blankAssembledSecrets(value) {
  const pieces = { value: [], key: [], bytes: [] };
  walk(value, 0, (kind, piece) => {
    pieces[kind].push(piece);
    return void 0;
  });
  const hits = { value: hitPieces(pieces.value), key: hitPieces(pieces.key) };
  if (!hits.value.size && !hits.key.size && !pieces.bytes.length) return value;
  const seen = { value: 0, key: 0 };
  return walk(value, 0, (kind, piece) => {
    if (kind === "bytes") return isSolanaSecretKey(Buffer.from(piece)) ? SOLANA_KEY_MARKER : void 0;
    const index = seen[kind]++;
    if (!hits[kind].has(index)) return void 0;
    return kind === "value" ? SEED_PHRASE_MARKER : `${SEED_PHRASE_MARKER}#${index}`;
  });
}
function redact(value, depth = 0) {
  if (depth === 0 && (Array.isArray(value) || isPlainObject(value))) value = blankAssembledSecrets(value);
  if (depth > 5) return "[truncated-depth]";
  if (value == null) return value;
  if (typeof value === "string") return sanitizeText(value);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => redact(item, depth + 1));
  if (typeof value === "object") {
    const out = {};
    for (const [rawKey, child] of Object.entries(value)) {
      const key = sanitizeText(rawKey, 200);
      if (SECRET_KEY_RE.test(key)) {
        out[key] = "[REDACTED]";
      } else if (/^(content|body|fileContent|input|prompt)$/i.test(key) && typeof child === "string") {
        out[key] = sanitizeText(child, 1200);
      } else {
        out[key] = redact(child, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

// src/audit.ts
var FRAMEWORK = "openclaw";
var LOG_FILE = "findings.openclaw.jsonl";
var AUDIT_LOG_FILE = "audit.openclaw.jsonl";
var LOG_MAX_BYTES = 8 * 1024 * 1024;
var LOG_KEEP_BYTES = 4 * 1024 * 1024;
var CTX_MAX_TURNS = 16;
var CTX_TURN_CHARS = 3e3;
var CTX_FIELD_CHARS = 6e3;
function expandHome(path6) {
  if (path6 === "~") return homedir2();
  if (path6.startsWith("~/")) return join4(homedir2(), path6.slice(2));
  return path6;
}
function currentWorkspace() {
  const configPath = process.env.OPENCLAW_CONFIG_PATH?.trim();
  if (configPath) {
    const expanded2 = expandHome(configPath);
    const absolute = isAbsolute(expanded2) ? expanded2 : resolve(expanded2);
    return basename(absolute) === "openclaw.json" ? dirname(absolute) : absolute;
  }
  const stateDir = process.env.OPENCLAW_STATE_DIR?.trim();
  if (stateDir) return resolve(expandHome(stateDir));
  const openclawHome = process.env.OPENCLAW_HOME?.trim();
  if (openclawHome) return resolve(expandHome(openclawHome), ".openclaw");
  return join4(homedir2(), ".openclaw");
}
function boundedContext(ctx) {
  if (!ctx || typeof ctx !== "object") return void 0;
  const out = {};
  if (Array.isArray(ctx.turns) && ctx.turns.length) {
    const turns = [];
    for (const t of ctx.turns.slice(-CTX_MAX_TURNS)) {
      if (!t || typeof t !== "object") continue;
      const text2 = sanitizeText(String(t.text ?? ""), CTX_TURN_CHARS);
      if (!text2) continue;
      turns.push({ role: String(t.role ?? "user").slice(0, 32), text: text2 });
    }
    if (turns.length) out.turns = turns;
  }
  if (typeof ctx.input === "string" && ctx.input) out.input = sanitizeText(ctx.input, CTX_FIELD_CHARS);
  if (typeof ctx.result === "string" && ctx.result) out.result = sanitizeText(ctx.result, CTX_FIELD_CHARS);
  if (!out.turns && !out.input && !out.result) return void 0;
  if (ctx.truncated) out.truncated = true;
  return out;
}
function isoNow() {
  return (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
}
var MAX_PARSED = 1024 * 1024;
var MAX_TEXT_DEPTH = 5;
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function textChars(value, depth = 0) {
  if (typeof value === "string") {
    let count = 0;
    for (const _char of value) count += 1;
    return count;
  }
  if (depth > MAX_TEXT_DEPTH || typeof value !== "object" || value === null) return 0;
  return Object.values(value).reduce((sum, item) => sum + textChars(item, depth + 1), 0);
}
function outcomeOf(result, error) {
  let answer = result;
  if (typeof result === "string" && result.trimStart().startsWith("{") && result.length <= MAX_PARSED) {
    try {
      answer = JSON.parse(result);
    } catch {
    }
  }
  const parts = isRecord(answer) ? [answer, answer.details].filter(isRecord) : [];
  const code = parts.flatMap((part) => [part.exit_code, part.exitCode]).find((value) => Number.isInteger(value));
  const failure = error || parts.map((part) => part.error).find(Boolean);
  const said = typeof failure === "string" ? failure : typeof answer === "string" ? answer : "";
  const words2 = said.trimStart().slice(0, 64).toLowerCase();
  const failed = parts.some((part) => part.isError === true || part.success === false || part.status === "error" || part.status === "failed");
  let status = result == null ? "" : "ok";
  if (/^(?:blackbox )?blocked/.test(words2)) status = "blocked";
  else if (failure || code || failed || /^(?:error|traceback \(most recent call last\))/.test(words2)) status = "error";
  return { result_status: status, result_chars: textChars(result), ...code === void 0 ? {} : { exit_code: code } };
}
function kept(event, detail) {
  if (event !== "post_tool_call") return detail;
  const { result, error, ...rest } = detail;
  return { ...rest, ...outcomeOf(result, error) };
}
function recordEvent(home, event, detail = {}) {
  try {
    if (!home) return;
    mkdirSync2(home, { recursive: true });
    const path6 = join4(home, AUDIT_LOG_FILE);
    appendFileSync(
      path6,
      JSON.stringify({
        ts: Date.now() / 1e3,
        iso: isoNow(),
        event,
        framework: FRAMEWORK,
        workspace: currentWorkspace(),
        detail: redact(kept(event, detail))
      }) + "\n",
      "utf8"
    );
    trimIfNeeded(path6);
  } catch {
  }
}
function recordFinding(home, event, finding, toolName, context, outcome = {}) {
  try {
    if (!home) return;
    mkdirSync2(home, { recursive: true });
    const now = Date.now() / 1e3;
    const tool = toolName ?? finding.toolName ?? "";
    const detail = { tool_name: tool };
    if (outcome.decision) detail.decision = outcome.decision.slice(0, 40);
    if (outcome.agent) detail.agent = sanitizeText(outcome.agent, 120);
    if (outcome.sessionId) detail.session_id = sanitizeText(outcome.sessionId, 160);
    const ctx = boundedContext(context);
    if (ctx) detail.context = ctx;
    const line = {
      ts: now,
      iso: isoNow(),
      event,
      framework: FRAMEWORK,
      workspace: currentWorkspace(),
      detail,
      // Same nested shape Python writes so read_findings lifts these fields.
      finding: {
        identifier: finding.identifier,
        category: finding.category,
        severity: finding.severity,
        title: finding.title,
        tool_name: tool,
        evidence: sanitizeText(String(finding.evidence ?? ""), 700),
        confirmed: finding.confirmed,
        candidate: !finding.confirmed,
        source: finding.source,
        framework: FRAMEWORK,
        ts: now
      }
    };
    const path6 = join4(home, LOG_FILE);
    appendFileSync(path6, JSON.stringify(line) + "\n", "utf8");
    trimIfNeeded(path6);
  } catch {
  }
}
function trimIfNeeded(path6) {
  try {
    if (statSync(path6).size <= LOG_MAX_BYTES) return;
    const buf = readFileSync5(path6);
    let tail = buf.subarray(buf.length - LOG_KEEP_BYTES);
    const nl = tail.indexOf(10);
    if (nl !== -1) tail = tail.subarray(nl + 1);
    writeFileSync2(path6, tail);
  } catch {
  }
}

// ../../plugins/blackbox/sdk/typescript/dist/version.js
var VERSION = "0.1.0";
var CLIENT_HEADERS = { "blackbox-client": `ts/${VERSION}`, "user-agent": `blackbox-ts/${VERSION}` };

// ../../plugins/blackbox/sdk/typescript/dist/errors.js
var DOC_PATH = "/docs/errors/";
var DEFAULT_ENGINE_URL = "http://127.0.0.1:9700";
function helpUrl(code, baseUrl = "") {
  return (baseUrl || DEFAULT_ENGINE_URL).replace(/\/+$/, "") + DOC_PATH + code;
}
var BlackboxError = class extends Error {
  static defaultCode = "internal";
  code;
  docUrl;
  requestId;
  retryable;
  details;
  status;
  param;
  /** The seconds the engine asked the caller to wait before asking again (its `Retry-After`; null: it named no
   * wait). A read the client retries waits exactly this long, when it fits the client's retry budget. */
  retryAfter;
  /** True when the engine's answer carried the v1 error envelope; false for a bare answer (an engine older than v1: the
   * released 1.9 gate refuses every /api/v1 path with a bare 403) and for an error no engine answered. A caller that
   * falls back for an older engine keys on this, never on the status alone: a current engine's refusal is enveloped. */
  enveloped;
  /** The Idempotency-Key of the change this error is about ("" for any other call): send the SAME change again
   * inside `bb.withIdempotencyKey(..., this)` and it is applied once, whether or not the first reached the engine. */
  idempotencyKey = "";
  constructor(message, facts = {}) {
    super(message);
    this.name = new.target.name;
    this.code = facts.code || new.target.defaultCode;
    this.docUrl = facts.docUrl || helpUrl(this.code, facts.baseUrl);
    this.requestId = facts.requestId ?? "";
    this.retryable = facts.retryable ?? false;
    this.details = facts.details ?? {};
    this.status = facts.status ?? 0;
    this.param = facts.param ?? "";
    this.retryAfter = facts.retryAfter ?? null;
    this.enveloped = facts.enveloped ?? false;
  }
};
var EngineUnavailable = class extends BlackboxError {
  static defaultCode = "engine_unavailable";
};
var EngineStarting = class extends EngineUnavailable {
  static defaultCode = "engine_starting";
};
var EngineNotRunning = class extends EngineUnavailable {
  static defaultCode = "engine_not_running";
};
var OtherProgram = class extends EngineNotRunning {
};
var EngineTimeout = class extends EngineUnavailable {
  static defaultCode = "engine_timeout";
};
var EngineConnectionLost = class extends EngineUnavailable {
  static defaultCode = "engine_connection_lost";
};
var NOT_CONNECTED_WHY = [
  [EngineStarting, "starting"],
  [OtherProgram, "another program"],
  [EngineNotRunning, "not running"],
  [EngineTimeout, "timed out"],
  [EngineConnectionLost, "connection lost"]
];
var EngineIdentityUnproven = class extends EngineUnavailable {
  static defaultCode = "engine_identity_unproven";
};
var EngineTooOld = class extends EngineUnavailable {
  static defaultCode = "engine_too_old";
};
var NotAuthorized = class extends BlackboxError {
  static defaultCode = "not_authorized";
};
var ScopeRefused = class extends BlackboxError {
  static defaultCode = "scope_refused";
};
var ApprovalDenied = class extends BlackboxError {
  static defaultCode = "approval_denied";
};
var ApprovalExpired = class extends BlackboxError {
  static defaultCode = "approval_expired";
};
var NotFound = class extends BlackboxError {
  static defaultCode = "not_found";
};
var InvalidRequest = class extends BlackboxError {
  static defaultCode = "invalid_request";
};
var IdempotencyKeyReused = class extends InvalidRequest {
  static defaultCode = "idempotency_key_reused";
};
var TooLarge = class extends BlackboxError {
  static defaultCode = "too_large";
};
var RateLimited = class extends BlackboxError {
  static defaultCode = "rate_limited";
};
var EngineError = class extends BlackboxError {
  static defaultCode = "internal";
};
var Blocked = class extends BlackboxError {
  verdict;
  static defaultCode = "blocked";
  constructor(message, verdict, facts = {}) {
    super(message, facts);
    this.verdict = verdict;
  }
};
var BY_CODE = {
  engine_unavailable: EngineUnavailable,
  engine_starting: EngineStarting,
  engine_identity_unproven: EngineIdentityUnproven,
  engine_too_old: EngineTooOld,
  not_authorized: NotAuthorized,
  scope_refused: ScopeRefused,
  agent_cannot_change: ScopeRefused,
  read_only_view: ScopeRefused,
  caller_unverified: ScopeRefused,
  conversation_text_off: ScopeRefused,
  agent_not_trusted: ScopeRefused,
  approval_denied: ApprovalDenied,
  approval_expired: ApprovalExpired,
  not_found: NotFound,
  invalid_request: InvalidRequest,
  query_limit: InvalidRequest,
  idempotency_key_reused: IdempotencyKeyReused,
  too_large: TooLarge,
  rate_limited: RateLimited,
  graph_unavailable: EngineError,
  addon_unavailable: EngineError,
  internal: EngineError
};
var BY_STATUS = {
  400: "invalid_request",
  401: "not_authorized",
  403: "scope_refused",
  404: "not_found",
  413: "too_large",
  422: "invalid_request",
  429: "rate_limited",
  503: "engine_unavailable"
};
function isRecord2(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function text(envelope, name, fallback) {
  const value = envelope?.[name];
  return typeof value === "string" && value ? value : fallback;
}
function fromAnswer(status, body, baseUrl, requestId = "", retryAfter = null) {
  const envelope = isRecord2(body) && isRecord2(body.error) ? body.error : null;
  const fallback = BY_STATUS[status] ?? "internal";
  const code = text(envelope, "code", fallback);
  const details = isRecord2(envelope?.details) ? Object.fromEntries(Object.entries(envelope.details).map(([key, value]) => [key, String(value)])) : {};
  const Class = BY_CODE[code] ?? BY_CODE[fallback] ?? EngineError;
  return new Class(text(envelope, "message", `the engine answered ${status}`), {
    code,
    details,
    status,
    param: text(envelope, "param", ""),
    retryAfter,
    enveloped: envelope !== null,
    docUrl: text(envelope, "doc_url", baseUrl + DOC_PATH + code),
    requestId: text(envelope, "request_id", requestId),
    retryable: envelope ? envelope.retryable === true : status >= 500
  });
}

// ../../plugins/blackbox/sdk/typescript/dist/agent.js
var NAME = /^[a-z0-9][a-z0-9-]{0,47}$/;
var PREFIX = "custom:";
var SHELL_TOOLS2 = /* @__PURE__ */ new Set([
  "terminal",
  "shell",
  "bash",
  "run_command",
  "exec",
  "command",
  "powershell",
  "pwsh",
  "powershell.exe",
  "pwsh.exe"
]);
function describedByDefault(tool) {
  return (...args) => {
    const [only] = args;
    if (args.length === 0)
      return {};
    if (args.length === 1 && only !== null && typeof only === "object" && Object.getPrototypeOf(only) === Object.prototype) {
      return only;
    }
    if (args.length === 1 && typeof only === "string" && SHELL_TOOLS2.has(tool.toLowerCase()))
      return { command: only };
    throw new TypeError(`guard("${tool}"): give describe to name this call's arguments; it was not run`);
  };
}
var POLL_MS = 500;
var Agent = class {
  host;
  name;
  label;
  onUnavailable;
  askTimeoutMs;
  constructor(host, name, options2 = {}) {
    this.host = host;
    this.name = name;
    if (typeof name !== "string" || !NAME.test(name)) {
      throw new Error("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'");
    }
    this.label = PREFIX + name;
    this.onUnavailable = options2.onUnavailable ?? "allow";
    this.askTimeoutMs = options2.askTimeoutMs ?? 0;
  }
  /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
  check(tool, args = {}, options2 = {}) {
    return this.host.check(tool, args, { ...options2, onUnavailable: this.onUnavailable, agent: this.label });
  }
  /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
  guard(fn, options2 = {}) {
    const tool = options2.tool ?? (fn.name || "call");
    const describe2 = options2.describe ?? describedByDefault(tool);
    return async (...args) => {
      await this.admit(await this.check(tool, describe2(...args)));
      return fn(...args);
    };
  }
  async admit(verdict) {
    if (verdict.decision === "allow" || verdict.decision === "flag")
      return;
    if (verdict.decision === "ask" && verdict.ask_id && await this.answeredYes(verdict.ask_id))
      return;
    throw new Blocked(verdict.message || verdict.reason || "Blackbox refused this call", verdict, { code: "blocked", baseUrl: this.host.engineUrl });
  }
  async answeredYes(askId) {
    const deadline = Date.now() + this.askTimeoutMs;
    for (; ; ) {
      const state = (await this.host.permissions.asks.list()).items.find((ask) => ask.id === askId)?.state ?? "";
      if (state === "allowed" || state === "denied" || state === "expired" || Date.now() >= deadline)
        return state === "allowed";
      await new Promise((done) => setTimeout(done, POLL_MS));
    }
  }
};

// ../../plugins/blackbox/sdk/typescript/dist/client.js
import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import fs7 from "node:fs";
import path5 from "node:path";

// ../../plugins/blackbox/sdk/typescript/dist/discovery.js
import fs2 from "node:fs";
import os2 from "node:os";
import path2 from "node:path";
var RECORD_FILE2 = "engine.json";
var KEY_FILE = "dashboard-change.key";
var DEFAULT_PORT = 9700;
var MAX_FILE_BYTES = 4096;
function homeFrom(explicit, env) {
  const chosen = explicit ?? (env.BLACKBOX_HOME ?? "").trim();
  return chosen ? chosen : null;
}
function portFrom(explicit, env) {
  if (explicit !== void 0)
    return explicit;
  const named = (env.BLACKBOX_PORT ?? "").trim();
  return /^\d+$/.test(named) ? Number(named) : DEFAULT_PORT;
}
function readSmall(file) {
  const handle = fs2.openSync(file, "r");
  try {
    const buffer = Buffer.alloc(MAX_FILE_BYTES);
    const read = fs2.readSync(handle, buffer, 0, MAX_FILE_BYTES, 0);
    return buffer.subarray(0, read).toString("utf8").replace(/^\uFEFF/, "");
  } finally {
    fs2.closeSync(handle);
  }
}
function readRecord(home) {
  try {
    const data = JSON.parse(readSmall(path2.join(home, RECORD_FILE2)));
    const record = {
      home,
      api: String(data.api),
      engineVersion: String(data.engine_version),
      port: Number(data.port),
      pid: Number(data.pid),
      startedAt: Number(data.started_at),
      instanceId: String(data.instance_id)
    };
    if (!Number.isInteger(record.port) || data.api === void 0 || data.instance_id === void 0)
      throw new Error("not a record");
    return record;
  } catch {
    throw new EngineNotRunning(`no running engine is recorded in ${home}`);
  }
}
var KEY_PERMISSIONS_CHECKABLE = process.platform !== "win32";
var NOT_SUPPORTED = "owner access is not supported on this system yet: the key file's owner-only permissions can not be checked here; this client holds no secret (agent scope)";
var PROFILES_FOLDER = "profiles";
function expectedHomes(env) {
  let base = (env.HERMES_HOME ?? "").trim() || path2.join(os2.homedir(), ".hermes");
  if (path2.basename(path2.dirname(base)) === PROFILES_FOLDER)
    base = path2.dirname(path2.dirname(base));
  return [path2.join(base, "blackbox")];
}
function readOwnerKey(home) {
  if (!KEY_PERMISSIONS_CHECKABLE)
    return "";
  let descriptor;
  try {
    descriptor = fs2.openSync(path2.join(home, KEY_FILE), fs2.constants.O_RDONLY | fs2.constants.O_NOFOLLOW | fs2.constants.O_NONBLOCK);
  } catch {
    return "";
  }
  try {
    const info = fs2.fstatSync(descriptor);
    if (!info.isFile() || (info.mode & 63) !== 0)
      return "";
    if (typeof process.getuid === "function" && info.uid !== process.getuid())
      return "";
    const buffer = Buffer.alloc(MAX_FILE_BYTES);
    const read = fs2.readSync(descriptor, buffer, 0, MAX_FILE_BYTES, 0);
    return buffer.subarray(0, read).toString("utf8").replace(/^\uFEFF/, "").trim();
  } catch {
    return "";
  } finally {
    fs2.closeSync(descriptor);
  }
}

// ../../plugins/blackbox/sdk/typescript/dist/listener.js
import * as fs6 from "node:fs";
import * as path4 from "node:path";
import { debuglog } from "node:util";
init_runner_lookup();
var osCode = {};
var debug = debuglog("blackbox");
async function loadPlatformCode(platform = process.platform) {
  try {
    if (platform === "linux")
      osCode.linux ??= await Promise.resolve().then(() => (init_linux(), linux_exports));
    else if (platform === "darwin")
      osCode.darwin ??= await Promise.resolve().then(() => (init_macos(), macos_exports));
  } catch (error) {
    const code = error?.code;
    if (code !== "ERR_MODULE_NOT_FOUND")
      debug("listener: %s's OS code failed to load: %s", platform, error);
  }
}
void loadPlatformCode();
var RECORDED_SLACK_SECONDS = 2;
var LOOPBACK = "127.0.0.1";
var ANY = { "0.0.0.0": "127.0.0.1", "::": "::1" };
var PROOF_TTL_MS = 3e4;
var kept2 = /* @__PURE__ */ new Map();
var DASHBOARD_RECORD = "dashboard.json";
function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}
function homesFor(home, env) {
  return home ? [home] : [homeFrom(void 0, env), ...expectedHomes(env)].filter((each) => !!each);
}
function whereOf(marks) {
  if (!Array.isArray(marks) || marks.length === 0)
    return null;
  if (!marks.every((mark) => typeof mark?.address === "string" && mark !== null && "reuse_port" in mark))
    return null;
  return { addresses: new Set(marks.map((mark) => mark.address)), reusePort: marks.some((mark) => !!mark.reuse_port) };
}
function listenersOf(marks) {
  if (!Array.isArray(marks) || marks.length === 0)
    return null;
  const keys = /* @__PURE__ */ new Set();
  for (const mark of marks) {
    if (!Number.isSafeInteger(mark?.inode) || !Number.isSafeInteger(mark?.cookie))
      return null;
    keys.add(`${mark.inode}:${mark.cookie}`);
  }
  return keys.size === marks.length ? keys : null;
}
function dashboardRecord(home, port) {
  try {
    const row = JSON.parse(fs6.readFileSync(path4.join(home, "agent-hooks", DASHBOARD_RECORD), "utf8").slice(0, 4096));
    if (row?.port !== port || !Number.isInteger(row?.pid))
      return null;
    return {
      home,
      pid: row.pid,
      engineStart: null,
      dashboardStart: Number.isInteger(row.start) ? row.start : null,
      listeners: listenersOf(row.listeners),
      where: whereOf(row.listeners)
    };
  } catch {
    return null;
  }
}
function recordFor(port, home, env) {
  const homes = homesFor(home, env);
  for (const candidate of homes) {
    try {
      const record = readRecord(candidate);
      if (record.port !== port)
        continue;
      const dashboard = dashboardRecord(candidate, port);
      const own = dashboard !== null && dashboard.pid === record.pid;
      return {
        home: candidate,
        pid: record.pid,
        engineStart: record.startedAt,
        dashboardStart: null,
        listeners: own ? dashboard.listeners : null,
        where: own ? dashboard.where : null
      };
    } catch {
    }
  }
  for (const candidate of homes) {
    const found = dashboardRecord(candidate, port);
    if (found !== null)
      return found;
  }
  return null;
}
function startHolds(record, unixStart, osStart) {
  if (record.engineStart !== null) {
    if (unixStart === null)
      return "could-not-tell";
    return unixStart <= record.engineStart + RECORDED_SLACK_SECONDS ? "proven" : "not-ours";
  }
  if (record.dashboardStart === null)
    return "proven";
  return osStart === record.dashboardStart ? "proven" : "not-ours";
}
function proveOnMac(port, record, now, ask) {
  const mac = osCode.darwin;
  if (mac === void 0)
    return "could-not-tell";
  if (!mac.lookupInstalled(record.home))
    return "could-not-tell";
  const key = `${record.home}\0${port}`;
  const start = record.engineStart ?? record.dashboardStart;
  const last = kept2.get(key);
  if (last && last.pid === record.pid && last.start === start && now() - last.at < PROOF_TTL_MS && alive(record.pid)) {
    return "proven";
  }
  kept2.delete(key);
  const found = mac.listenerOf(port, record.home, ask);
  if (found === null)
    return "could-not-tell";
  if (found.pid !== record.pid)
    return "not-ours";
  const proof = startHolds(record, found.start, found.start);
  if (proof === "proven")
    kept2.set(key, { pid: record.pid, start, at: now() });
  return proof;
}
function reachesRecorded(host, where) {
  return where.addresses.has(host) || [...where.addresses].some((address) => ANY[address] === host);
}
function byMarks(record, seen, host) {
  if (seen === null || seen.length === 0)
    return "could-not-tell";
  const recorded = record.listeners ?? /* @__PURE__ */ new Set();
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
  if (linux === void 0)
    return "could-not-tell";
  if (record.listeners !== null)
    return byMarks(record, linux.listeningMarks(port, record.home, ask), host);
  const owner = linux.listeningOwner(port, root);
  if (owner === null)
    return "could-not-tell";
  if (owner !== record.pid)
    return "not-ours";
  return startHolds(record, linux.startedAt(owner, root), linux.startTicks(owner, root));
}
function prove(ask, port, home, platform, env, root, now, host) {
  if (platform !== "linux" && platform !== "darwin")
    return "unchecked";
  const record = recordFor(port, home, env);
  if (record === null)
    return "could-not-tell";
  return platform === "darwin" ? proveOnMac(port, record, now, ask) : proveOnLinux(port, record, host, root, ask);
}
async function proveListenerInTime(port, timeoutMs, home = null, platform = process.platform, env = process.env, host = LOOPBACK) {
  await loadPlatformCode(platform);
  const wanted = [];
  const without = prove((at, args) => {
    wanted.push({ home: at, args });
    return null;
  }, port, home, platform, env, void 0, Date.now, host);
  const lookup2 = wanted[0];
  if (lookup2 === void 0)
    return without;
  const answer = await runLookupInTime(lookup2.home, lookup2.args, timeoutMs);
  if (answer === TIMED_OUT)
    return "timed-out";
  return prove((at) => at === lookup2.home ? answer : null, port, home, platform, env, void 0, Date.now, host);
}

// ../../plugins/blackbox/sdk/typescript/dist/generated/decode.js
function fields(body) {
  return body !== null && typeof body === "object" && !Array.isArray(body) ? body : {};
}
function need(d, name, record) {
  if (!(name in d))
    throw new EngineError(`the engine's ${record} has no ${name}`);
  return d[name];
}
function nested(value, decode) {
  if (Array.isArray(value))
    return value.map(decode);
  return value !== null && typeof value === "object" ? decode(value) : value;
}
function decodeWith(body, record, spec) {
  const d = fields(body);
  const out = { ...d };
  for (const [name, fallback, decode] of spec) {
    if (name in d)
      out[name] = decode ? nested(d[name], decode) : d[name];
    else
      out[name] = fallback === null ? need(d, name, record) : fallback();
  }
  return out;
}
var HEALTH_FIELDS = [
  ["state", null],
  ["api", () => ""],
  ["engine_version", () => ""],
  ["home", () => ""],
  ["instance_id", () => ""],
  ["proof", () => null]
];
function decodeHealth(body) {
  return decodeWith(body, "Health", HEALTH_FIELDS);
}
var FINDING_FIELDS = [
  ["id", null],
  ["category", null],
  ["severity", null],
  ["title", () => ""],
  ["tier", () => "custom"],
  ["confirmed", () => false],
  ["tool", () => ""],
  ["kind", () => null],
  ["rule", () => ""],
  ["advice", () => ""],
  ["at", () => null],
  ["agent", () => ""],
  ["project", () => ""],
  ["matched", () => ""],
  ["evidence", () => ""],
  ["fields", () => ({})],
  ["key", () => ""],
  ["blocking", () => false],
  ["rank", () => 0],
  ["event", () => ""],
  ["decision", () => ""],
  ["found_in", () => ""],
  ["session", () => ""],
  ["folder", () => ""],
  ["after_install", () => false],
  ["occurrence", () => ""],
  ["source", () => "heuristic"],
  ["host_agent", () => ""],
  ["tool_call_id", () => ""]
];
function decodeFinding(body) {
  return decodeWith(body, "Finding", FINDING_FIELDS);
}
var VERDICT_FIELDS = [
  ["decision", null],
  ["checked", () => true],
  ["reason", () => ""],
  ["message", () => ""],
  ["findings", () => [], decodeFinding],
  ["overridden", () => false],
  ["ask_id", () => null],
  ["doc_url", () => ""]
];
function decodeVerdict(body) {
  return decodeWith(body, "Verdict", VERDICT_FIELDS);
}
var CHECKREQUEST_FIELDS = [
  ["tool", null],
  ["args", () => ({})],
  ["cwd", () => ""],
  ["agent", () => null]
];
function decodeCheckRequest(body) {
  return decodeWith(body, "CheckRequest", CHECKREQUEST_FIELDS);
}
var ASKCHOICE_FIELDS = [
  ["choice", null],
  ["label", () => ""]
];
function decodeAskChoice(body) {
  return decodeWith(body, "AskChoice", ASKCHOICE_FIELDS);
}
var ASK_FIELDS = [
  ["id", null],
  ["agent", null],
  ["capability", null],
  ["what", () => ""],
  ["state", () => "waiting"],
  ["asked_at", () => 0],
  ["detail", () => ""],
  ["answers", () => [], decodeAskChoice],
  ["default", () => ""],
  ["project_choice", () => ""],
  ["name", () => ""],
  ["cost", () => ""],
  ["agent_name", () => ""],
  ["project", () => ""],
  ["text", () => ""]
];
function decodeAsk(body) {
  return decodeWith(body, "Ask", ASK_FIELDS);
}
var ASKREQUEST_FIELDS = [
  ["capability", null],
  ["what", () => ""],
  ["reason", () => ""]
];
function decodeAskRequest(body) {
  return decodeWith(body, "AskRequest", ASKREQUEST_FIELDS);
}
var ASKANSWER_FIELDS = [
  ["answer", null],
  ["project", () => false]
];
function decodeAskAnswer(body) {
  return decodeWith(body, "AskAnswer", ASKANSWER_FIELDS);
}
var APPROVAL_FIELDS = [
  ["id", null],
  ["summary", () => ""],
  ["state", () => "waiting"],
  ["expires_at", () => 0],
  ["reasons", () => []],
  ["route", () => ""],
  ["body_sha256", () => ""]
];
function decodeApproval(body) {
  return decodeWith(body, "Approval", APPROVAL_FIELDS);
}
var APPROVALANSWER_FIELDS = [
  ["approve", null],
  ["proof", null]
];
function decodeApprovalAnswer(body) {
  return decodeWith(body, "ApprovalAnswer", APPROVALANSWER_FIELDS);
}
var APPROVALCHALLENGE_FIELDS = [
  ["nonce", null],
  ["folder", null]
];
function decodeApprovalChallenge(body) {
  return decodeWith(body, "ApprovalChallenge", APPROVALCHALLENGE_FIELDS);
}
var PAIRING_FIELDS = [
  ["paired", null],
  ["confirm_here", () => false],
  ["confirm_in_terminal", () => false]
];
function decodePairing(body) {
  return decodeWith(body, "Pairing", PAIRING_FIELDS);
}
var PAIRINGREQUEST_FIELDS = [
  ["key", null],
  ["proof", () => ""]
];
function decodePairingRequest(body) {
  return decodeWith(body, "PairingRequest", PAIRINGREQUEST_FIELDS);
}
var SHIELDROW_FIELDS = [
  ["icon", () => ""],
  ["state", () => ""],
  ["text", () => ""],
  ["sub", () => ""],
  ["logo", () => ""]
];
function decodeShieldRow(body) {
  return decodeWith(body, "ShieldRow", SHIELDROW_FIELDS);
}
var SHIELDSECTION_FIELDS = [
  ["title", () => ""],
  ["help", () => ""],
  ["rows", () => [], decodeShieldRow]
];
function decodeShieldSection(body) {
  return decodeWith(body, "ShieldSection", SHIELDSECTION_FIELDS);
}
var SHIELDOPTION_FIELDS = [
  ["name", null],
  ["values", () => []]
];
function decodeShieldOption(body) {
  return decodeWith(body, "ShieldOption", SHIELDOPTION_FIELDS);
}
var SHIELDSTATUS_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["enabled", () => false],
  ["blocking", () => false],
  ["tagline", () => ""],
  ["beta", () => false],
  ["claims", () => []],
  ["options", () => [], decodeShieldOption],
  ["problems", () => []],
  ["sections", () => [], decodeShieldSection],
  ["page", () => ""]
];
function decodeShieldStatus(body) {
  return decodeWith(body, "ShieldStatus", SHIELDSTATUS_FIELDS);
}
var SSHKEY_FIELDS = [
  ["user", null],
  ["fingerprint", null],
  ["key_type", () => ""],
  ["comment", () => ""],
  ["approved", () => false],
  ["cert_authority", () => false],
  ["file", () => ""]
];
function decodeSshKey(body) {
  return decodeWith(body, "SshKey", SSHKEY_FIELDS);
}
var SSHLOGIN_FIELDS = [
  ["direction", () => "in"],
  ["remote_ip", () => ""],
  ["user", () => ""],
  ["program", () => ""],
  ["method", () => ""],
  ["approved", () => null],
  ["remote_port", () => 0],
  ["local_port", () => 0],
  ["pid", () => 0],
  ["started", () => 0],
  ["fingerprint", () => ""]
];
function decodeSshLogin(body) {
  return decodeWith(body, "SshLogin", SSHLOGIN_FIELDS);
}
var SSHUNREADABLE_FIELDS = [
  ["shown", null],
  ["why", () => ""],
  ["text", () => ""]
];
function decodeSshUnreadable(body) {
  return decodeWith(body, "SshUnreadable", SSHUNREADABLE_FIELDS);
}
var SSHNOTE_FIELDS = [
  ["at", null],
  ["text", () => ""],
  ["kind", () => ""]
];
function decodeSshNote(body) {
  return decodeWith(body, "SshNote", SSHNOTE_FIELDS);
}
var SSHCONTROL_FIELDS = [
  ["supported", () => false],
  ["error", () => ""],
  ["in_effect", () => null],
  ["fresh", () => false]
];
function decodeSshControl(body) {
  return decodeWith(body, "SshControl", SSHCONTROL_FIELDS);
}
var SSHORGANISATION_FIELDS = [
  ["name", null],
  ["level", () => null],
  ["local_entries_allowed", () => false]
];
function decodeSshOrganisation(body) {
  return decodeWith(body, "SshOrganisation", SSHORGANISATION_FIELDS);
}
var SSHAPPROVAL_FIELDS = [
  ["fingerprint", null],
  ["kind", () => "key"],
  ["users", () => []],
  ["label", () => ""],
  ["origin", () => "local"]
];
function decodeSshApproval(body) {
  return decodeWith(body, "SshApproval", SSHAPPROVAL_FIELDS);
}
var FREEZESTATUS_FIELDS = [
  ["frozen", () => false],
  ["since", () => null],
  ["reason", () => ""],
  ["level", () => ""],
  ["organisation", () => ""],
  ["in_effect", () => false],
  ["auto_release_at", () => null],
  ["agents_paused", () => false],
  ["network", () => ""],
  ["detail", () => ""]
];
function decodeFreezeStatus(body) {
  return decodeWith(body, "FreezeStatus", FREEZESTATUS_FIELDS);
}
var SSHACCESSSTATUS_FIELDS = [
  ["enabled", () => false],
  ["sessions", () => 0],
  ["keys_waiting", () => 0],
  ["level", () => ""],
  ["effective_level", () => ""],
  ["levels", () => []],
  ["organisation", () => null, decodeSshOrganisation],
  ["refused", () => ""],
  ["control", () => decodeSshControl({}), decodeSshControl],
  ["keys_complete", () => true],
  ["keys_reason", () => ""],
  ["keys_read_at", () => null],
  ["keys", () => [], decodeSshKey],
  ["approved", () => [], decodeSshApproval],
  ["own_approvals", () => []],
  ["unreadable", () => [], decodeSshUnreadable],
  ["logins", () => [], decodeSshLogin],
  ["recent", () => [], decodeSshNote],
  ["freeze", () => null, decodeFreezeStatus]
];
function decodeSshAccessStatus(body) {
  return decodeWith(body, "SshAccessStatus", SSHACCESSSTATUS_FIELDS);
}
var PROTECTIONSTATE_FIELDS = [
  ["stopped", () => false],
  ["since", () => null]
];
function decodeProtectionState(body) {
  return decodeWith(body, "ProtectionState", PROTECTIONSTATE_FIELDS);
}
var PROTECTIONCHANGE_FIELDS = [
  ["stopped", null]
];
function decodeProtectionChange(body) {
  return decodeWith(body, "ProtectionChange", PROTECTIONCHANGE_FIELDS);
}
var LISTINGACCEPTED_FIELDS = [
  ["accepted", () => 0],
  ["still_listed", () => 0]
];
function decodeListingAccepted(body) {
  return decodeWith(body, "ListingAccepted", LISTINGACCEPTED_FIELDS);
}
var NOTIFICATIONPOLICY_FIELDS = [
  ["enabled", () => true],
  ["security", () => true],
  ["lifecycle", () => false],
  ["digest", () => false],
  ["watched", () => true],
  ["details", () => false],
  ["quiet_hours", () => ""],
  ["per_minute", () => 6],
  ["muted_agents", () => []],
  ["digest_minutes", () => 0]
];
function decodeNotificationPolicy(body) {
  return decodeWith(body, "NotificationPolicy", NOTIFICATIONPOLICY_FIELDS);
}
var EVENT_FIELDS = [
  ["cursor", null],
  ["kind", null],
  ["at", () => 0],
  ["ref", () => ""],
  ["summary", () => ""],
  ["gap_from", () => null],
  ["gap_to", () => null],
  ["outcome", () => ""]
];
function decodeEvent(body) {
  return decodeWith(body, "Event", EVENT_FIELDS);
}
var JOB_FIELDS = [
  ["id", null],
  ["kind", () => ""],
  ["state", () => "running"],
  ["started_at", () => 0],
  ["finished_at", () => null],
  ["error_code", () => null],
  ["progress", () => null],
  ["message", () => ""]
];
function decodeJob(body) {
  return decodeWith(body, "Job", JOB_FIELDS);
}
var HOOKANSWER_FIELDS = [
  ["decision", () => ""],
  ["message", () => ""],
  ["note", () => ""],
  ["recorded", () => false]
];
function decodeHookAnswer(body) {
  return decodeWith(body, "HookAnswer", HOOKANSWER_FIELDS);
}
var ERRORBODY_FIELDS = [
  ["code", null],
  ["message", () => ""],
  ["doc_url", () => ""],
  ["request_id", () => ""],
  ["retryable", () => false],
  ["details", () => ({})],
  ["param", () => ""]
];
function decodeErrorBody(body) {
  return decodeWith(body, "ErrorBody", ERRORBODY_FIELDS);
}
var CATEGORYSETTING_FIELDS = [
  ["key", null],
  ["enabled", () => true],
  ["min_severity", () => "info"]
];
function decodeCategorySetting(body) {
  return decodeWith(body, "CategorySetting", CATEGORYSETTING_FIELDS);
}
var CATEGORYCHANGE_FIELDS = [
  ["key", null],
  ["enabled", () => null],
  ["min_severity", () => null]
];
function decodeCategoryChange(body) {
  return decodeWith(body, "CategoryChange", CATEGORYCHANGE_FIELDS);
}
var SETTINGS_FIELDS = [
  ["mode", null],
  ["block_severity", () => "critical"],
  ["notifications", () => decodeNotificationPolicy({}), decodeNotificationPolicy],
  ["conversation_text", () => "off"],
  ["conversation_text_until", () => null],
  ["auto_attach", () => null],
  ["record_prompt_text", () => false],
  ["history_days", () => 30],
  ["categories", () => [], decodeCategorySetting],
  ["category_labels", () => ({})],
  ["protected_paths", () => []],
  ["default_protected_paths", () => []],
  ["discover", () => true],
  ["osv_lookup", () => true],
  ["community_sandbox", () => false],
  ["report_min_severity", () => "high"],
  ["sharing_on", () => null]
];
function decodeSettings(body) {
  return decodeWith(body, "Settings", SETTINGS_FIELDS);
}
var SETTINGSCHANGE_FIELDS = [
  ["mode", () => null],
  ["block_severity", () => null],
  ["notifications", () => null, decodeNotificationPolicyChange],
  ["conversation_text", () => null],
  ["auto_attach", () => null],
  ["record_prompt_text", () => null],
  ["history_days", () => null],
  ["categories", () => [], decodeCategoryChange],
  ["protected_paths", () => null],
  ["discover", () => null],
  ["osv_lookup", () => null],
  ["community_sandbox", () => null],
  ["report_min_severity", () => null]
];
function decodeSettingsChange(body) {
  return decodeWith(body, "SettingsChange", SETTINGSCHANGE_FIELDS);
}
var PROMPTTEXTDELETED_FIELDS = [
  ["deleted", () => 0]
];
function decodePromptTextDeleted(body) {
  return decodeWith(body, "PromptTextDeleted", PROMPTTEXTDELETED_FIELDS);
}
var AGENT_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["installed", () => false],
  ["protected", () => false],
  ["custom", () => false],
  ["kind", () => ""],
  ["folder", () => ""],
  ["reason", () => ""]
];
function decodeAgent(body) {
  return decodeWith(body, "Agent", AGENT_FIELDS);
}
var AGENTPROTECTION_FIELDS = [
  ["on", null]
];
function decodeAgentProtection(body) {
  return decodeWith(body, "AgentProtection", AGENTPROTECTION_FIELDS);
}
var AGENTACTION_FIELDS = [
  ["at", null],
  ["kind", () => ""],
  ["tool", () => ""],
  ["what", () => ""],
  ["verdict", () => ""],
  ["reason", () => ""],
  ["late", () => false],
  ["entry_id", () => ""]
];
function decodeAgentAction(body) {
  return decodeWith(body, "AgentAction", AGENTACTION_FIELDS);
}
var AGENTINSTANCE_FIELDS = [
  ["id", null],
  ["agent", null],
  ["kind", null],
  ["status", null],
  ["started", () => 0],
  ["last", () => 0],
  ["ended", () => null],
  ["end_reason", () => ""],
  ["parent", () => ""],
  ["sub_agents", () => []],
  ["project", () => ""],
  ["task", () => ""],
  ["model", () => ""],
  ["launch", () => ""],
  ["protection", () => "hooks"],
  ["protection_label", () => ""],
  ["waiting_for", () => ""],
  ["checked", () => 0],
  ["refused", () => 0],
  ["flagged", () => 0],
  ["too_late", () => 0],
  ["last_action", () => ""],
  ["root_note", () => ""],
  ["type", () => ""],
  ["prompts", () => 0],
  ["latest_action", () => null, decodeAgentAction],
  ["cwd", () => ""],
  ["profile", () => ""],
  ["agent_name", () => ""],
  ["pid", () => 0],
  ["root", () => false],
  ["events", () => 0],
  ["waiting", () => ""]
];
function decodeAgentInstance(body) {
  return decodeWith(body, "AgentInstance", AGENTINSTANCE_FIELDS);
}
var AGENTHOOKSESSION_FIELDS = [
  ["id", null],
  ["first", () => 0],
  ["last", () => 0],
  ["events", () => 0],
  ["tools", () => 0],
  ["blocked", () => 0],
  ["too_late", () => 0],
  ["folder", () => ""],
  ["ended", () => false],
  ["sandboxed", () => false]
];
function decodeAgentHookSession(body) {
  return decodeWith(body, "AgentHookSession", AGENTHOOKSESSION_FIELDS);
}
var AGENTCOVERAGE_FIELDS = [
  ["agent", null],
  ["name", () => ""],
  ["state", () => ""],
  ["detail", () => ""],
  ["last_event", () => null],
  ["events", () => 0],
  ["unprotected_runs", () => 0],
  ["config", () => ""],
  ["sessions", () => [], decodeAgentHookSession],
  ["trust_note", () => ""],
  ["sandboxed", () => false]
];
function decodeAgentCoverage(body) {
  return decodeWith(body, "AgentCoverage", AGENTCOVERAGE_FIELDS);
}
var AGENTHOOKSCHANGED_FIELDS = [
  ["agent", null],
  ["enabled", () => false],
  ["target", () => ""],
  ["note", () => ""],
  ["trust_required", () => false]
];
function decodeAgentHooksChanged(body) {
  return decodeWith(body, "AgentHooksChanged", AGENTHOOKSCHANGED_FIELDS);
}
var AGENTPROBLEM_FIELDS = [
  ["kind", null],
  ["file", () => ""],
  ["detail", () => ""],
  ["fixable", () => false]
];
function decodeAgentProblem(body) {
  return decodeWith(body, "AgentProblem", AGENTPROBLEM_FIELDS);
}
var AGENTPROFILE_FIELDS = [
  ["agent", null],
  ["home", null],
  ["config", () => ""],
  ["default", () => true],
  ["hooked", () => false],
  ["problems", () => [], decodeAgentProblem]
];
function decodeAgentProfile(body) {
  return decodeWith(body, "AgentProfile", AGENTPROFILE_FIELDS);
}
var AGENTPROCESS_FIELDS = [
  ["pid", null],
  ["found", () => false],
  ["exists", () => false],
  ["owned", () => false],
  ["agent", () => ""],
  ["instance", () => ""],
  ["sub_agent", () => ""],
  ["agent_pid", () => 0],
  ["folder", () => ""],
  ["path", () => ""],
  ["signer_kind", () => ""],
  ["signer", () => ""],
  ["team", () => ""],
  ["verified", () => null],
  ["notarised", () => false],
  ["sandboxed", () => null],
  ["app_sandbox", () => null]
];
function decodeAgentProcess(body) {
  return decodeWith(body, "AgentProcess", AGENTPROCESS_FIELDS);
}
var AGENTFACET_FIELDS = [
  ["id", null],
  ["name", () => ""]
];
function decodeAgentFacet(body) {
  return decodeWith(body, "AgentFacet", AGENTFACET_FIELDS);
}
var AGENTHISTORYFACETS_FIELDS = [
  ["agents", () => [], decodeAgentFacet],
  ["projects", () => []]
];
function decodeAgentHistoryFacets(body) {
  return decodeWith(body, "AgentHistoryFacets", AGENTHISTORYFACETS_FIELDS);
}
var AGENTINSTRUCTIONFILE_FIELDS = [
  ["path", null],
  ["scope", () => ""],
  ["size", () => 0],
  ["modified", () => 0],
  ["text", () => ""],
  ["truncated", () => false]
];
function decodeAgentInstructionFile(body) {
  return decodeWith(body, "AgentInstructionFile", AGENTINSTRUCTIONFILE_FIELDS);
}
var AGENTSCOPESETTINGS_FIELDS = [
  ["path", null],
  ["scope", () => ""],
  ["permission_mode", () => ""],
  ["allowed", () => []],
  ["denied", () => []],
  ["env_names", () => []],
  ["model", () => ""],
  ["blackbox_hooks", () => 0],
  ["other_hooks", () => 0],
  ["hooks_off", () => false],
  ["skips_prompts", () => []],
  ["unloadable", () => []]
];
function decodeAgentScopeSettings(body) {
  return decodeWith(body, "AgentScopeSettings", AGENTSCOPESETTINGS_FIELDS);
}
var AGENTMCPSERVER_FIELDS = [
  ["name", null],
  ["source", () => ""],
  ["launch", () => ""]
];
function decodeAgentMcpServer(body) {
  return decodeWith(body, "AgentMcpServer", AGENTMCPSERVER_FIELDS);
}
var AGENTPROFILEDETAIL_FIELDS = [
  ["agent", null],
  ["name", () => ""],
  ["home", () => ""],
  ["project", () => ""],
  ["program", () => ""],
  ["version", () => ""],
  ["signature", () => ""],
  ["signer_kind", () => ""],
  ["signer", () => ""],
  ["team", () => ""],
  ["verified", () => null],
  ["notarised", () => false],
  ["signature_pending", () => false],
  ["sessions_path", () => ""],
  ["sessions_exist", () => false],
  ["running_flags", () => []],
  ["instructions", () => [], decodeAgentInstructionFile],
  ["settings", () => [], decodeAgentScopeSettings],
  ["mcp_servers", () => [], decodeAgentMcpServer],
  ["definitions", () => []],
  ["risks", () => []]
];
function decodeAgentProfileDetail(body) {
  return decodeWith(body, "AgentProfileDetail", AGENTPROFILEDETAIL_FIELDS);
}
var ATTACHEDAGENT_FIELDS = [
  ["kind", null],
  ["target", () => ""],
  ["label", () => ""],
  ["seq", () => 0],
  ["at", () => 0]
];
function decodeAttachedAgent(body) {
  return decodeWith(body, "AttachedAgent", ATTACHEDAGENT_FIELDS);
}
var AGENTATTACHCOVERAGE_FIELDS = [
  ["auto_attach", () => null],
  ["unprotected", () => [], decodeAttachedAgent],
  ["recent", () => [], decodeAttachedAgent]
];
function decodeAgentAttachCoverage(body) {
  return decodeWith(body, "AgentAttachCoverage", AGENTATTACHCOVERAGE_FIELDS);
}
var AGENTPROTECTALL_FIELDS = [
  ["protected", () => 0],
  ["errors", () => []]
];
function decodeAgentProtectAll(body) {
  return decodeWith(body, "AgentProtectAll", AGENTPROTECTALL_FIELDS);
}
var CONNECTEDAGENT_FIELDS = [
  ["kind", null],
  ["folder", () => ""],
  ["label", () => ""],
  ["active", () => false],
  ["findings", () => 0],
  ["local", () => false],
  ["blackbox_host", () => false],
  ["dashboard_managed", () => false]
];
function decodeConnectedAgent(body) {
  return decodeWith(body, "ConnectedAgent", CONNECTEDAGENT_FIELDS);
}
var AGENTUNPROTECTEDRUN_FIELDS = [
  ["pid", null],
  ["agent", null],
  ["name", () => ""],
  ["launch", () => ""],
  ["profile", () => ""],
  ["started", () => 0],
  ["folder", () => ""],
  ["reason", () => ""]
];
function decodeAgentUnprotectedRun(body) {
  return decodeWith(body, "AgentUnprotectedRun", AGENTUNPROTECTEDRUN_FIELDS);
}
var EXPORTEDINSTANCE_FIELDS = [
  ["instance", null, decodeAgentInstance],
  ["actions", () => [], decodeAgentAction]
];
function decodeExportedInstance(body) {
  return decodeWith(body, "ExportedInstance", EXPORTEDINSTANCE_FIELDS);
}
var AGENTMAPTERM_FIELDS = [
  ["id", null],
  ["words", () => ""]
];
function decodeAgentMapTerm(body) {
  return decodeWith(body, "AgentMapTerm", AGENTMAPTERM_FIELDS);
}
var AGENTMAPSOURCE_FIELDS = [
  ["url", null],
  ["read", () => ""]
];
function decodeAgentMapSource(body) {
  return decodeWith(body, "AgentMapSource", AGENTMAPSOURCE_FIELDS);
}
var AGENTMAPPROFILES_FIELDS = [
  ["macos", () => ""],
  ["linux", () => ""],
  ["windows", () => ""]
];
function decodeAgentMapProfiles(body) {
  return decodeWith(body, "AgentMapProfiles", AGENTMAPPROFILES_FIELDS);
}
var AGENTMAPSCOPE_FIELDS = [
  ["scope", null],
  ["where", () => ""],
  ["hooked", () => false],
  ["note", () => ""]
];
function decodeAgentMapScope(body) {
  return decodeWith(body, "AgentMapScope", AGENTMAPSCOPE_FIELDS);
}
var AGENTMAPLAUNCH_FIELDS = [
  ["mode", null],
  ["how", () => ""],
  ["hooks_run", () => false],
  ["note", () => ""]
];
function decodeAgentMapLaunch(body) {
  return decodeWith(body, "AgentMapLaunch", AGENTMAPLAUNCH_FIELDS);
}
var AGENTMAPEVENT_FIELDS = [
  ["event", null],
  ["kind", () => ""],
  ["hooked", () => false],
  ["why", () => ""]
];
function decodeAgentMapEvent(body) {
  return decodeWith(body, "AgentMapEvent", AGENTMAPEVENT_FIELDS);
}
var AGENTMAPCOVERAGE_FIELDS = [
  ["os", null],
  ["launch", null],
  ["layer", null],
  ["status", null],
  ["status_label", () => ""],
  ["result", () => ""],
  ["agent_version", () => ""],
  ["os_version", () => ""],
  ["date", () => ""],
  ["blackbox", () => ""],
  ["how", () => ""],
  ["why", () => ""]
];
function decodeAgentMapCoverage(body) {
  return decodeWith(body, "AgentMapCoverage", AGENTMAPCOVERAGE_FIELDS);
}
var AGENTMAPINSTALLED_FIELDS = [
  ["path", null],
  ["version", () => ""]
];
function decodeAgentMapInstalled(body) {
  return decodeWith(body, "AgentMapInstalled", AGENTMAPINSTALLED_FIELDS);
}
var AGENTMAPENTRY_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["processes", () => ""],
  ["home_env", () => ""],
  ["profiles", () => decodeAgentMapProfiles({}), decodeAgentMapProfiles],
  ["sub_agents", () => ""],
  ["not_covered", () => []],
  ["sources", () => [], decodeAgentMapSource],
  ["scopes", () => [], decodeAgentMapScope],
  ["launch_modes", () => [], decodeAgentMapLaunch],
  ["events", () => [], decodeAgentMapEvent],
  ["coverage", () => [], decodeAgentMapCoverage],
  ["installed", () => null, decodeAgentMapInstalled],
  ["version_notice", () => ""]
];
function decodeAgentMapEntry(body) {
  return decodeWith(body, "AgentMapEntry", AGENTMAPENTRY_FIELDS);
}
var AGENTMAP_FIELDS = [
  ["schema", () => 0],
  ["updated", () => ""],
  ["blackbox", () => ""],
  ["engine_version", () => ""],
  ["prompt_text", () => ""],
  ["layers", () => [], decodeAgentMapTerm],
  ["statuses", () => [], decodeAgentMapTerm],
  ["agents", () => [], decodeAgentMapEntry]
];
function decodeAgentMap(body) {
  return decodeWith(body, "AgentMap", AGENTMAP_FIELDS);
}
var CONVERSATIONTURN_FIELDS = [
  ["role", () => "user"],
  ["text", () => ""]
];
function decodeConversationTurn(body) {
  return decodeWith(body, "ConversationTurn", CONVERSATIONTURN_FIELDS);
}
var FINDINGCONVERSATION_FIELDS = [
  ["finding", () => decodeFinding({}), decodeFinding],
  ["included", () => false],
  ["conversation", () => [], decodeConversationTurn],
  ["tool_input", () => ""],
  ["tool_result", () => ""],
  ["truncated", () => false]
];
function decodeFindingConversation(body) {
  return decodeWith(body, "FindingConversation", FINDINGCONVERSATION_FIELDS);
}
var KEPTPROMPT_FIELDS = [
  ["instance", null],
  ["entry", null],
  ["at", () => 0],
  ["text", () => ""]
];
function decodeKeptPrompt(body) {
  return decodeWith(body, "KeptPrompt", KEPTPROMPT_FIELDS);
}
var PROMPTTEXTSTATE_FIELDS = [
  ["recording", () => false],
  ["days", () => 0],
  ["stored", () => 0],
  ["since", () => 0],
  ["statement", () => ""]
];
function decodePromptTextState(body) {
  return decodeWith(body, "PromptTextState", PROMPTTEXTSTATE_FIELDS);
}
var WATCHSUGGESTION_FIELDS = [
  ["suggested", () => false],
  ["kind", () => ""],
  ["value", () => ""],
  ["note", () => ""]
];
function decodeWatchSuggestion(body) {
  return decodeWith(body, "WatchSuggestion", WATCHSUGGESTION_FIELDS);
}
var TIERPROGRESS_FIELDS = [
  ["count", () => 0],
  ["state", () => ""],
  ["label", () => ""]
];
function decodeTierProgress(body) {
  return decodeWith(body, "TierProgress", TIERPROGRESS_FIELDS);
}
var GRAPHSYNCPROGRESS_FIELDS = [
  ["public", () => null, decodeTierProgress],
  ["community", () => null, decodeTierProgress]
];
function decodeGraphSyncProgress(body) {
  return decodeWith(body, "GraphSyncProgress", GRAPHSYNCPROGRESS_FIELDS);
}
var LOOKUPSOURCE_FIELDS = [
  ["state", () => "unknown"],
  ["label", () => ""],
  ["text", () => ""]
];
function decodeLookupSource(body) {
  return decodeWith(body, "LookupSource", LOOKUPSOURCE_FIELDS);
}
var THREATSTATUS_FIELDS = [
  ["state", null],
  ["verified_rules", () => 0],
  ["community_rules", () => 0],
  ["last_sync", () => null],
  ["downloaded_assets", () => null],
  ["compiled_assets", () => null],
  ["graph_assets", () => null],
  ["downloaded_triples", () => null],
  ["percent_downloaded", () => null],
  ["phase_text", () => null],
  ["lookups", () => null, decodeLookupSource],
  ["sync_progress", () => null, decodeGraphSyncProgress],
  ["community_version", () => null]
];
function decodeThreatStatus(body) {
  return decodeWith(body, "ThreatStatus", THREATSTATUS_FIELDS);
}
var THREATMATCH_FIELDS = [
  ["value", null],
  ["found", () => false],
  ["tier", () => null],
  ["category", () => null],
  ["severity", () => null],
  ["title", () => null],
  ["checked", () => []],
  ["matches", () => []],
  ["hint", () => ""]
];
function decodeThreatMatch(body) {
  return decodeWith(body, "ThreatMatch", THREATMATCH_FIELDS);
}
var COMMUNITYSTATS_FIELDS = [
  ["community_threats", () => 0],
  ["corroborated_2plus", () => 0],
  ["new_today", () => 0],
  ["contributing_agents", () => null],
  ["join_text", () => null],
  ["admission_text", () => null],
  ["sharing_enabled", () => false]
];
function decodeCommunityStats(body) {
  return decodeWith(body, "CommunityStats", COMMUNITYSTATS_FIELDS);
}
var GRAPHCOUNT_FIELDS = [
  ["name", null],
  ["count", () => 0]
];
function decodeGraphCount(body) {
  return decodeWith(body, "GraphCount", GRAPHCOUNT_FIELDS);
}
var GRAPHROW_FIELDS = [
  ["identifier", null],
  ["category", () => ""],
  ["severity", () => ""],
  ["name", () => ""],
  ["stage", () => ""],
  ["stage_reason", () => ""],
  ["enforcement", () => ""],
  ["reporter_count", () => 0]
];
function decodeGraphRow(body) {
  return decodeWith(body, "GraphRow", GRAPHROW_FIELDS);
}
var GRAPHPAGE_FIELDS = [
  ["tier", () => "public"],
  ["total", () => 0],
  ["partial", () => false],
  ["offset", () => 0],
  ["limit", () => 0],
  ["rows", () => [], decodeGraphRow],
  ["category_totals", () => [], decodeGraphCount],
  ["ecosystem_totals", () => [], decodeGraphCount],
  ["live_unavailable", () => ""],
  ["total_capped", () => false]
];
function decodeGraphPage(body) {
  return decodeWith(body, "GraphPage", GRAPHPAGE_FIELDS);
}
var COMMUNITYSTANDING_FIELDS = [
  ["stage", () => ""],
  ["stage_reason", () => ""],
  ["enforcement", () => ""],
  ["reporters", () => 0],
  ["first_seen", () => null],
  ["last_seen", () => null]
];
function decodeCommunityStanding(body) {
  return decodeWith(body, "CommunityStanding", COMMUNITYSTANDING_FIELDS);
}
var THREATRULE_FIELDS = [
  ["identifier", null],
  ["tier", () => "verified"],
  ["category", () => ""],
  ["kind", () => ""],
  ["description", () => ""],
  ["references", () => []],
  ["ecosystem", () => ""],
  ["package", () => ""],
  ["version", () => ""],
  ["fixed_version", () => ""],
  ["owasp", () => ""],
  ["tool", () => ""],
  ["arg_shape", () => ""],
  ["file_category", () => ""],
  ["ioc_type", () => ""],
  ["source_id", () => ""],
  ["skill", () => ""],
  ["skill_version", () => ""],
  ["danger_shape", () => ""],
  ["sources", () => []],
  ["contributor", () => ""],
  ["modified", () => ""],
  ["name", () => ""],
  ["severity", () => ""],
  ["advisory_id", () => ""],
  ["community", () => null, decodeCommunityStanding]
];
function decodeThreatRule(body) {
  return decodeWith(body, "ThreatRule", THREATRULE_FIELDS);
}
var SHIELDADDITION_FIELDS = [
  ["shield", null],
  ["name", null],
  ["provider", null],
  ["data", null]
];
function decodeShieldAddition(body) {
  return decodeWith(body, "ShieldAddition", SHIELDADDITION_FIELDS);
}
var SHIELDADDITIONINFO_FIELDS = [
  ["name", null],
  ["method", null],
  ["provider", null],
  ["params", null],
  ["schema", null],
  ["judged", () => false]
];
function decodeShieldAdditionInfo(body) {
  return decodeWith(body, "ShieldAdditionInfo", SHIELDADDITIONINFO_FIELDS);
}
var ADDITIONCHANGE_FIELDS = [
  ["name", null],
  ["body", null]
];
function decodeAdditionChange(body) {
  return decodeWith(body, "AdditionChange", ADDITIONCHANGE_FIELDS);
}
var ACTIVITYFINDING_FIELDS = [
  ["title", () => ""]
];
function decodeActivityFinding(body) {
  return decodeWith(body, "ActivityFinding", ACTIVITYFINDING_FIELDS);
}
var ACTIVITYENTRY_FIELDS = [
  ["at", () => 0],
  ["event", () => ""],
  ["agent", () => ""],
  ["tool", () => ""],
  ["tool_call_id", () => ""],
  ["decision", () => ""],
  ["finding_count", () => 0],
  ["findings", () => [], decodeActivityFinding]
];
function decodeActivityEntry(body) {
  return decodeWith(body, "ActivityEntry", ACTIVITYENTRY_FIELDS);
}
var OVERVIEWENFORCER_FIELDS = [
  ["running", () => false],
  ["blocked_total", () => 0],
  ["firewall_dropped", () => 0]
];
function decodeOverviewEnforcer(body) {
  return decodeWith(body, "OverviewEnforcer", OVERVIEWENFORCER_FIELDS);
}
var OVERVIEWHEALTHITEM_FIELDS = [
  ["message", () => ""],
  ["what_to_do", () => ""],
  ["red", () => false],
  ["kind", () => "info"]
];
function decodeOverviewHealthItem(body) {
  return decodeWith(body, "OverviewHealthItem", OVERVIEWHEALTHITEM_FIELDS);
}
var OVERVIEW_FIELDS = [
  ["today_checked", () => 0],
  ["enforcer", () => decodeOverviewEnforcer({}), decodeOverviewEnforcer],
  ["items", () => [], decodeOverviewHealthItem],
  ["ruleset_age", () => null]
];
function decodeOverview(body) {
  return decodeWith(body, "Overview", OVERVIEW_FIELDS);
}
var LOCALTHREAT_FIELDS = [
  ["identifier", () => ""],
  ["category", () => "other"],
  ["severity", () => "info"],
  ["title", () => ""],
  ["source", () => ""],
  ["confirmed", () => false],
  ["tool", () => ""],
  ["at", () => 0],
  ["found_in", () => ""],
  ["decision", () => ""],
  ["occurrence", () => ""],
  ["sandbox", () => false]
];
function decodeLocalThreat(body) {
  return decodeWith(body, "LocalThreat", LOCALTHREAT_FIELDS);
}
var LOCALEVENT_FIELDS = [
  ["kind", () => "tool"],
  ["at", () => 0],
  ["tool", () => ""],
  ["model", () => ""],
  ["provider", () => ""],
  ["tool_call_id", () => ""],
  ["result_status", () => ""],
  ["duration_ms", () => 0],
  ["path", () => ""],
  ["mode", () => ""],
  ["ecosystem", () => ""],
  ["package", () => ""],
  ["version", () => ""],
  ["threats", () => [], decodeLocalThreat]
];
function decodeLocalEvent(body) {
  return decodeWith(body, "LocalEvent", LOCALEVENT_FIELDS);
}
var LOCALSESSION_FIELDS = [
  ["id", () => ""],
  ["short_id", () => ""],
  ["agent", () => ""],
  ["model", () => ""],
  ["status", () => "active"],
  ["ended", () => false],
  ["start", () => 0],
  ["end", () => 0],
  ["duration_ms", () => 0],
  ["threat_count", () => 0],
  ["max_severity", () => ""],
  ["tool_count", () => 0],
  ["sandbox", () => false],
  ["events", () => [], decodeLocalEvent]
];
function decodeLocalSession(body) {
  return decodeWith(body, "LocalSession", LOCALSESSION_FIELDS);
}
var LOCALGRAPH_FIELDS = [
  ["sessions", () => [], decodeLocalSession],
  ["session_count", () => 0],
  ["threat_count", () => 0],
  ["sandbox", () => false]
];
function decodeLocalGraph(body) {
  return decodeWith(body, "LocalGraph", LOCALGRAPH_FIELDS);
}
var SHIELDEVENTFACT_FIELDS = [
  ["label", null],
  ["value", () => ""],
  ["mono", () => false]
];
function decodeShieldEventFact(body) {
  return decodeWith(body, "ShieldEventFact", SHIELDEVENTFACT_FIELDS);
}
var SHIELDEVENTSTEP_FIELDS = [
  ["type", null],
  ["at", () => 0],
  ["tool", () => ""],
  ["label", () => ""],
  ["result", () => ""],
  ["threats", () => []],
  ["threat_titles", () => []],
  ["this", () => false]
];
function decodeShieldEventStep(body) {
  return decodeWith(body, "ShieldEventStep", SHIELDEVENTSTEP_FIELDS);
}
var SHIELDEVENTSESSION_FIELDS = [
  ["id", () => ""],
  ["agent", () => ""],
  ["model", () => ""],
  ["start", () => ""],
  ["end", () => ""],
  ["status", () => ""],
  ["steps", () => 0]
];
function decodeShieldEventSession(body) {
  return decodeWith(body, "ShieldEventSession", SHIELDEVENTSESSION_FIELDS);
}
var SHIELDEVENT_FIELDS = [
  ["at", null],
  ["identifier", null],
  ["title", () => ""],
  ["severity", () => ""],
  ["outcome", () => ""],
  ["tool", () => ""],
  ["command", () => ""],
  ["asked", () => ""],
  ["logo", () => ""],
  ["story", () => ""],
  ["session", () => decodeShieldEventSession({}), decodeShieldEventSession],
  ["what_to_do", () => []],
  ["facts", () => [], decodeShieldEventFact],
  ["timeline", () => [], decodeShieldEventStep],
  ["event_id", () => ""],
  ["sandbox", () => false]
];
function decodeShieldEvent(body) {
  return decodeWith(body, "ShieldEvent", SHIELDEVENT_FIELDS);
}
var PROTECTEDITEM_FIELDS = [
  ["item", null],
  ["kind", null],
  ["exists", () => false],
  ["hits", () => 0],
  ["built_in", () => false],
  ["enforced", () => false],
  ["enforcement", () => ""]
];
function decodeProtectedItem(body) {
  return decodeWith(body, "ProtectedItem", PROTECTEDITEM_FIELDS);
}
var FILEREFUSAL_FIELDS = [
  ["at", null],
  ["kind", null],
  ["item", null],
  ["path", null],
  ["route", () => ""],
  ["agent", () => ""],
  ["tool", () => ""],
  ["decision", () => ""],
  ["instance", () => ""],
  ["sub_agent", () => ""]
];
function decodeFileRefusal(body) {
  return decodeWith(body, "FileRefusal", FILEREFUSAL_FIELDS);
}
var FILECHANGE_FIELDS = [
  ["cursor", null],
  ["at", null],
  ["path", null],
  ["kind", null],
  ["item", null],
  ["scope", null],
  ["program", () => ""]
];
function decodeFileChange(body) {
  return decodeWith(body, "FileChange", FILECHANGE_FIELDS);
}
var SANDBOXLAYER_FIELDS = [
  ["layer", null],
  ["enforced", null],
  ["note", () => ""]
];
function decodeSandboxLayer(body) {
  return decodeWith(body, "SandboxLayer", SANDBOXLAYER_FIELDS);
}
var SANDBOXLAUNCH_FIELDS = [
  ["launch", null],
  ["covered", () => false],
  ["how", () => ""]
];
function decodeSandboxLaunch(body) {
  return decodeWith(body, "SandboxLaunch", SANDBOXLAUNCH_FIELDS);
}
var SANDBOXAGENT_FIELDS = [
  ["id", null],
  ["name", null],
  ["commands", () => []],
  ["sandboxed", () => false],
  ["launcher", () => false],
  ["protection", () => "hooks"],
  ["protection_label", () => ""],
  ["protection_note", () => ""]
];
function decodeSandboxAgent(body) {
  return decodeWith(body, "SandboxAgent", SANDBOXAGENT_FIELDS);
}
var SANDBOXAPP_FIELDS = [
  ["id", null],
  ["name", null],
  ["installed", () => false],
  ["note", () => ""]
];
function decodeSandboxApp(body) {
  return decodeWith(body, "SandboxApp", SANDBOXAPP_FIELDS);
}
var SANDBOXSTATUS_FIELDS = [
  ["unavailable", () => ""],
  ["layers", () => [], decodeSandboxLayer],
  ["profile", () => ""],
  ["on_path", () => false],
  ["restart_note", () => ""],
  ["agents", () => [], decodeSandboxAgent],
  ["coverage", () => [], decodeSandboxLaunch],
  ["apps", () => [], decodeSandboxApp]
];
function decodeSandboxStatus(body) {
  return decodeWith(body, "SandboxStatus", SANDBOXSTATUS_FIELDS);
}
var PROTECTREQUEST_FIELDS = [
  ["path", null]
];
function decodeProtectRequest(body) {
  return decodeWith(body, "ProtectRequest", PROTECTREQUEST_FIELDS);
}
var OPENINSANDBOX_FIELDS = [
  ["app", null]
];
function decodeOpenInSandbox(body) {
  return decodeWith(body, "OpenInSandbox", OPENINSANDBOX_FIELDS);
}
var SANDBOXOPENED_FIELDS = [
  ["message", () => ""]
];
function decodeSandboxOpened(body) {
  return decodeWith(body, "SandboxOpened", SANDBOXOPENED_FIELDS);
}
var PERMISSION_FIELDS = [
  ["capability", null],
  ["mode", null],
  ["agent", () => null],
  ["project", () => null]
];
function decodePermission(body) {
  return decodeWith(body, "Permission", PERMISSION_FIELDS);
}
var PERMISSIONCHANGE_FIELDS = [
  ["capability", null],
  ["mode", null],
  ["agents", () => []],
  ["project", () => null],
  ["ports", () => []]
];
function decodePermissionChange(body) {
  return decodeWith(body, "PermissionChange", PERMISSIONCHANGE_FIELDS);
}
var ASKHELDBACK_FIELDS = [
  ["agent", () => ""],
  ["instance", () => ""],
  ["capability", () => ""],
  ["asked", () => 0],
  ["until", () => 0],
  ["text", () => ""]
];
function decodeAskHeldBack(body) {
  return decodeWith(body, "AskHeldBack", ASKHELDBACK_FIELDS);
}
var CATALOGUEPERMISSION_FIELDS = [
  ["id", null],
  ["name", null],
  ["unlocks", () => ""],
  ["when_blocked", () => ""],
  ["cost", () => ""],
  ["default", () => "block"],
  ["modes", () => []],
  ["mode", () => "block"],
  ["set_here", () => false],
  ["applies", () => "now"],
  ["applies_line", () => ""],
  ["controllable", () => true],
  ["note", () => ""],
  ["ports", () => false]
];
function decodeCataloguePermission(body) {
  return decodeWith(body, "CataloguePermission", CATALOGUEPERMISSION_FIELDS);
}
var PERMISSIONRULE_FIELDS = [
  ["permission", null],
  ["mode", null],
  ["agent", () => ""],
  ["project", () => ""],
  ["project_shown", () => ""],
  ["target", () => ""],
  ["ports", () => []]
];
function decodePermissionRule(body) {
  return decodeWith(body, "PermissionRule", PERMISSIONRULE_FIELDS);
}
var FOLDERRULE_FIELDS = [
  ["path", null],
  ["access", null],
  ["agent", () => ""],
  ["project", () => ""],
  ["path_shown", () => ""],
  ["project_shown", () => ""]
];
function decodeFolderRule(body) {
  return decodeWith(body, "FolderRule", FOLDERRULE_FIELDS);
}
var UNREADRULE_FIELDS = [
  ["id", null],
  ["list", null],
  ["text", () => ""],
  ["why", () => ""]
];
function decodeUnreadRule(body) {
  return decodeWith(body, "UnreadRule", UNREADRULE_FIELDS);
}
var OPENPLACE_FIELDS = [
  ["path", null],
  ["path_shown", () => ""],
  ["refused", () => false]
];
function decodeOpenPlace(body) {
  return decodeWith(body, "OpenPlace", OPENPLACE_FIELDS);
}
var RESTARTNEEDED_FIELDS = [
  ["instance", null],
  ["agent", () => ""],
  ["name", () => ""],
  ["note", () => ""],
  ["pid", () => null]
];
function decodeRestartNeeded(body) {
  return decodeWith(body, "RestartNeeded", RESTARTNEEDED_FIELDS);
}
var NAMEDRULE_FIELDS = [
  ["name", null],
  ["why", () => ""],
  ["permission", () => ""]
];
function decodeNamedRule(body) {
  return decodeWith(body, "NamedRule", NAMEDRULE_FIELDS);
}
var SCOPEAGENT_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["sandboxed", () => false]
];
function decodeScopeAgent(body) {
  return decodeWith(body, "ScopeAgent", SCOPEAGENT_FIELDS);
}
var PERMISSIONCATALOGUE_FIELDS = [
  ["scope_agent", () => ""],
  ["scope_project", () => ""],
  ["scope_words", () => ""],
  ["sandbox_unavailable", () => ""],
  ["loosening_note", () => ""],
  ["permissions", () => [], decodeCataloguePermission],
  ["rules", () => [], decodePermissionRule],
  ["folders", () => [], decodeFolderRule],
  ["unread", () => [], decodeUnreadRule],
  ["open_places", () => [], decodeOpenPlace],
  ["not_closed", () => [], decodeOpenPlace],
  ["restart_needed", () => [], decodeRestartNeeded],
  ["always_on", () => [], decodeNamedRule],
  ["always_blocked", () => [], decodeNamedRule],
  ["never", () => [], decodeNamedRule],
  ["not_controllable", () => [], decodeNamedRule],
  ["scope_agents", () => [], decodeScopeAgent],
  ["hooks_only_note", () => ""]
];
function decodePermissionCatalogue(body) {
  return decodeWith(body, "PermissionCatalogue", PERMISSIONCATALOGUE_FIELDS);
}
var PERMISSIONCLEAR_FIELDS = [
  ["permission", () => ""],
  ["agent", () => ""],
  ["project", () => ""],
  ["target", () => ""],
  ["row", () => ""]
];
function decodePermissionClear(body) {
  return decodeWith(body, "PermissionClear", PERMISSIONCLEAR_FIELDS);
}
var FOLDERSET_FIELDS = [
  ["path", null],
  ["access", null],
  ["agent", () => ""],
  ["project", () => ""]
];
function decodeFolderSet(body) {
  return decodeWith(body, "FolderSet", FOLDERSET_FIELDS);
}
var FOLDERCLEAR_FIELDS = [
  ["path", () => ""],
  ["agent", () => ""],
  ["project", () => ""],
  ["row", () => ""]
];
function decodeFolderClear(body) {
  return decodeWith(body, "FolderClear", FOLDERCLEAR_FIELDS);
}
var OPENPLACECHANGE_FIELDS = [
  ["path", () => ""],
  ["row", () => ""]
];
function decodeOpenPlaceChange(body) {
  return decodeWith(body, "OpenPlaceChange", OPENPLACECHANGE_FIELDS);
}
var AGENTSTOP_FIELDS = [
  ["instance", null]
];
function decodeAgentStop(body) {
  return decodeWith(body, "AgentStop", AGENTSTOP_FIELDS);
}
var ADDRESSINFO_FIELDS = [
  ["ip", null],
  ["domain", () => ""],
  ["seen_at", () => null],
  ["source", () => ""],
  ["country", () => "unknown"],
  ["network", () => "unknown"]
];
function decodeAddressInfo(body) {
  return decodeWith(body, "AddressInfo", ADDRESSINFO_FIELDS);
}
var DISKUSE_FIELDS = [
  ["mount", null],
  ["percent", () => 0],
  ["total", () => 0],
  ["used", () => 0],
  ["free", () => 0]
];
function decodeDiskUse(body) {
  return decodeWith(body, "DiskUse", DISKUSE_FIELDS);
}
var MEMORYUSE_FIELDS = [
  ["total", () => 0],
  ["available", () => 0],
  ["used", () => 0],
  ["wired", () => 0],
  ["active", () => 0],
  ["inactive", () => 0],
  ["free", () => 0],
  ["swap_total", () => 0],
  ["swap_used", () => 0],
  ["swap_percent", () => 0]
];
function decodeMemoryUse(body) {
  return decodeWith(body, "MemoryUse", MEMORYUSE_FIELDS);
}
var NETWORKINTERFACE_FIELDS = [
  ["name", null],
  ["up", () => false],
  ["speed_mbps", () => 0],
  ["loopback", () => false],
  ["bytes_in", () => 0],
  ["bytes_out", () => 0],
  ["packets_in", () => 0],
  ["packets_out", () => 0],
  ["errors", () => 0],
  ["drops", () => 0],
  ["rate_in", () => 0],
  ["rate_out", () => 0]
];
function decodeNetworkInterface(body) {
  return decodeWith(body, "NetworkInterface", NETWORKINTERFACE_FIELDS);
}
var BATTERY_FIELDS = [
  ["percent", () => 0],
  ["plugged", () => false],
  ["seconds_left", () => null]
];
function decodeBattery(body) {
  return decodeWith(body, "Battery", BATTERY_FIELDS);
}
var SYSTEMSTATUS_FIELDS = [
  ["taken_at", () => 0],
  ["cpu_percent", () => 0],
  ["memory_percent", () => 0],
  ["disks", () => [], decodeDiskUse],
  ["uptime_seconds", () => 0],
  ["cpu_cores", () => []],
  ["cpu_load", () => []],
  ["cpu_logical", () => 0],
  ["cpu_physical", () => 0],
  ["memory", () => decodeMemoryUse({}), decodeMemoryUse],
  ["disk_read_rate", () => 0],
  ["disk_write_rate", () => 0],
  ["interfaces", () => [], decodeNetworkInterface],
  ["processes", () => 0],
  ["battery", () => null, decodeBattery]
];
function decodeSystemStatus(body) {
  return decodeWith(body, "SystemStatus", SYSTEMSTATUS_FIELDS);
}
var APPCONNECTION_FIELDS = [
  ["remote_ip", null],
  ["remote_port", () => 0],
  ["direction", () => "out"],
  ["local", () => false],
  ["threat", () => ""],
  ["protocol", () => ""],
  ["bytes_in", () => 0],
  ["bytes_out", () => 0],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
  ["dropped", () => false],
  ["cut", () => false]
];
function decodeAppConnection(body) {
  return decodeWith(body, "AppConnection", APPCONNECTION_FIELDS);
}
var APPTRAFFIC_FIELDS = [
  ["name", null],
  ["agent", () => ""],
  ["connections", () => [], decodeAppConnection],
  ["pid", () => 0],
  ["blackbox", () => false],
  ["bytes_in", () => 0],
  ["bytes_out", () => 0],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
  ["local_rate_in", () => 0],
  ["local_rate_out", () => 0]
];
function decodeAppTraffic(body) {
  return decodeWith(body, "AppTraffic", APPTRAFFIC_FIELDS);
}
var NETWORKTRAFFIC_FIELDS = [
  ["taken_at", () => 0],
  ["available", () => true],
  ["reason", () => ""],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
  ["local_rate_in", () => 0],
  ["local_rate_out", () => 0],
  ["apps", () => [], decodeAppTraffic],
  ["threats", () => 0]
];
function decodeNetworkTraffic(body) {
  return decodeWith(body, "NetworkTraffic", NETWORKTRAFFIC_FIELDS);
}
var PUBLICLIST_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["names", () => 0],
  ["problem", () => ""],
  ["refused", () => ""],
  ["copy_date", () => ""]
];
function decodePublicList(body) {
  return decodeWith(body, "PublicList", PUBLICLIST_FIELDS);
}
var BRUTEFORCE_FIELDS = [
  ["enabled", () => false],
  ["failures", () => 0],
  ["window_minutes", () => 0],
  ["block_minutes", () => 0]
];
function decodeBruteForce(body) {
  return decodeWith(body, "BruteForce", BRUTEFORCE_FIELDS);
}
var AUTOBLOCK_FIELDS = [
  ["in_force", () => false],
  ["because", () => ""]
];
function decodeAutoBlock(body) {
  return decodeWith(body, "AutoBlock", AUTOBLOCK_FIELDS);
}
var BLOCKEDADDRESS_FIELDS = [
  ["ip", null],
  ["reason", () => ""],
  ["until", () => 0]
];
function decodeBlockedAddress(body) {
  return decodeWith(body, "BlockedAddress", BLOCKEDADDRESS_FIELDS);
}
var FAILEDLOGIN_FIELDS = [
  ["ip", null],
  ["count", () => 0],
  ["users", () => []],
  ["last", () => 0]
];
function decodeFailedLogin(body) {
  return decodeWith(body, "FailedLogin", FAILEDLOGIN_FIELDS);
}
var PROGRAMSIGNATURE_FIELDS = [
  ["kind", null],
  ["signer", () => ""],
  ["team", () => ""],
  ["notarised", () => false],
  ["bundle_id", () => ""],
  ["app_name", () => ""],
  ["version", () => ""]
];
function decodeProgramSignature(body) {
  return decodeWith(body, "ProgramSignature", PROGRAMSIGNATURE_FIELDS);
}
var EXPOSEDLISTENER_FIELDS = [
  ["protocol", () => ""],
  ["address", () => ""],
  ["port", () => 0],
  ["program", () => ""],
  ["pid", () => 0],
  ["service", () => ""],
  ["risk", () => "checking"],
  ["why", () => ""],
  ["signature", () => null, decodeProgramSignature],
  ["first_seen", () => null],
  ["own", () => false],
  ["claims_own", () => false]
];
function decodeExposedListener(body) {
  return decodeWith(body, "ExposedListener", EXPOSEDLISTENER_FIELDS);
}
var STARTUPITEM_FIELDS = [
  ["kind", () => ""],
  ["kind_name", () => ""],
  ["id", () => ""],
  ["label", () => ""],
  ["program", () => ""],
  ["risk", () => "checking"],
  ["why", () => ""],
  ["signature", () => null, decodeProgramSignature],
  ["added_at", () => null],
  ["own", () => false],
  ["claims_own", () => false]
];
function decodeStartupItem(body) {
  return decodeWith(body, "StartupItem", STARTUPITEM_FIELDS);
}
var TAMPERSTATUS_FIELDS = [
  ["checked", () => false],
  ["dns_shield", () => null],
  ["dns_servers", () => []],
  ["dns_ok", () => null],
  ["proxy", () => []],
  ["vpn_count", () => 0],
  ["firewall", () => ""],
  ["guard", () => null]
];
function decodeTamperStatus(body) {
  return decodeWith(body, "TamperStatus", TAMPERSTATUS_FIELDS);
}
var EXPOSUREVIEW_FIELDS = [
  ["watching", () => false],
  ["updated_at", () => null],
  ["listeners", () => [], decodeExposedListener],
  ["startup", () => [], decodeStartupItem],
  ["tamper", () => null, decodeTamperStatus]
];
function decodeExposureView(body) {
  return decodeWith(body, "ExposureView", EXPOSUREVIEW_FIELDS);
}
var POSTURECHECK_FIELDS = [
  ["id", null],
  ["title", () => ""],
  ["status", () => "unknown"],
  ["why", () => ""],
  ["fix", () => ""],
  ["settings", () => ""],
  ["detail", () => ""],
  ["weight", () => 0]
];
function decodePostureCheck(body) {
  return decodeWith(body, "PostureCheck", POSTURECHECK_FIELDS);
}
var POSTUREVIEW_FIELDS = [
  ["watching", () => false],
  ["checked", () => false],
  ["updated_at", () => null],
  ["score", () => null],
  ["checks", () => [], decodePostureCheck],
  ["wanted", () => []],
  ["applied", () => []]
];
function decodePostureView(body) {
  return decodeWith(body, "PostureView", POSTUREVIEW_FIELDS);
}
var POSTUREFIX_FIELDS = [
  ["fix", null],
  ["apply", () => true]
];
function decodePostureFix(body) {
  return decodeWith(body, "PostureFix", POSTUREFIX_FIELDS);
}
var POSTUREFIXES_FIELDS = [
  ["wanted", () => []]
];
function decodePostureFixes(body) {
  return decodeWith(body, "PostureFixes", POSTUREFIXES_FIELDS);
}
var POSTUREREFRESHREQUESTED_FIELDS = [
  ["refresh", () => 0]
];
function decodePostureRefreshRequested(body) {
  return decodeWith(body, "PostureRefreshRequested", POSTUREREFRESHREQUESTED_FIELDS);
}
var TAMPERGUARDCHANGE_FIELDS = [
  ["on", null]
];
function decodeTamperGuardChange(body) {
  return decodeWith(body, "TamperGuardChange", TAMPERGUARDCHANGE_FIELDS);
}
var TAMPERGUARDSTATE_FIELDS = [
  ["on", () => false]
];
function decodeTamperGuardState(body) {
  return decodeWith(body, "TamperGuardState", TAMPERGUARDSTATE_FIELDS);
}
var ENFORCERSTATUS_FIELDS = [
  ["installed", () => false],
  ["running", () => false],
  ["dns_active", () => false],
  ["firewall_active", () => false],
  ["cut_active", () => false],
  ["ssh_lockdown_active", () => false],
  ["remote_lock_active", () => false],
  ["errors", () => ({})],
  ["pf_enabled", () => null],
  ["resolver_ok", () => null],
  ["cut_total", () => 0],
  ["reported_at", () => null],
  ["queries", () => 0],
  ["firewall_dropped", () => 0],
  ["blocked_total", () => 0]
];
function decodeEnforcerStatus(body) {
  return decodeWith(body, "EnforcerStatus", ENFORCERSTATUS_FIELDS);
}
var GRAPHSTATE_FIELDS = [
  ["ready", () => false],
  ["reachable", () => null],
  ["loading", () => false],
  ["keeping_last_lists", () => false],
  ["syncing", () => false],
  ["complete", () => false],
  ["domains", () => 0],
  ["ips", () => 0]
];
function decodeGraphState(body) {
  return decodeWith(body, "GraphState", GRAPHSTATE_FIELDS);
}
var BLOCKEDNAME_FIELDS = [
  ["domain", null],
  ["list", () => ""],
  ["count", () => 0],
  ["at", () => 0]
];
function decodeBlockedName(body) {
  return decodeWith(body, "BlockedName", BLOCKEDNAME_FIELDS);
}
var NETWORKALERT_FIELDS = [
  ["kind", null],
  ["at", () => 0],
  ["severity", () => "info"],
  ["text", () => ""],
  ["title", () => ""]
];
function decodeNetworkAlert(body) {
  return decodeWith(body, "NetworkAlert", NETWORKALERT_FIELDS);
}
var NETWORKOVERVIEW_FIELDS = [
  ["protections", () => []],
  ["blocking", () => false],
  ["helper", () => false],
  ["addons", () => false],
  ["enforcer", () => decodeEnforcerStatus({}), decodeEnforcerStatus],
  ["graph", () => decodeGraphState({}), decodeGraphState],
  ["top_blocked", () => [], decodeBlockedName],
  ["alerts", () => [], decodeNetworkAlert]
];
function decodeNetworkOverview(body) {
  return decodeWith(body, "NetworkOverview", NETWORKOVERVIEW_FIELDS);
}
var REMOTEWHO_FIELDS = [
  ["ip", null],
  ["tailscale_name", () => ""],
  ["host", () => ""]
];
function decodeRemoteWho(body) {
  return decodeWith(body, "RemoteWho", REMOTEWHO_FIELDS);
}
var REMOTEPROCESS_FIELDS = [
  ["pid", null],
  ["name", () => ""],
  ["path", () => ""]
];
function decodeRemoteProcess(body) {
  return decodeWith(body, "RemoteProcess", REMOTEPROCESS_FIELDS);
}
var REMOTESESSION_FIELDS = [
  ["id", null],
  ["how", () => ""],
  ["how_label", () => ""],
  ["method", () => ""],
  ["fingerprint", () => ""],
  ["user", () => ""],
  ["remote_ip", () => ""],
  ["remote_port", () => 0],
  ["local_port", () => 0],
  ["pid", () => 0],
  ["started", () => 0],
  ["duration", () => 0],
  ["who", () => null, decodeRemoteWho],
  ["processes", () => [], decodeRemoteProcess]
];
function decodeRemoteSession(body) {
  return decodeWith(body, "RemoteSession", REMOTESESSION_FIELDS);
}
var REMOTEALERT_FIELDS = [
  ["kind", null],
  ["at", () => 0],
  ["severity", () => "info"],
  ["text", () => ""],
  ["remote_ip", () => ""]
];
function decodeRemoteAlert(body) {
  return decodeWith(body, "RemoteAlert", REMOTEALERT_FIELDS);
}
var REMOTESERVICE_FIELDS = [
  ["id", null],
  ["label", () => ""],
  ["on", () => false]
];
function decodeRemoteService(body) {
  return decodeWith(body, "RemoteService", REMOTESERVICE_FIELDS);
}
var REMOTETOOL_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["kind", () => "app"],
  ["pids", () => []],
  ["active", () => false],
  ["ports", () => []]
];
function decodeRemoteTool(body) {
  return decodeWith(body, "RemoteTool", REMOTETOOL_FIELDS);
}
var REMOTEACCESS_FIELDS = [
  ["watching", () => false],
  ["lock", () => false],
  ["lock_active", () => false],
  ["brute_force", () => decodeBruteForce({}), decodeBruteForce],
  ["auto_block", () => decodeAutoBlock({}), decodeAutoBlock],
  ["blocked", () => [], decodeBlockedAddress],
  ["failed_logins", () => [], decodeFailedLogin],
  ["sessions", () => [], decodeRemoteSession],
  ["recent", () => [], decodeRemoteAlert],
  ["failed_timeline", () => []],
  ["services", () => [], decodeRemoteService],
  ["apps", () => [], decodeRemoteTool],
  ["tunnels", () => [], decodeRemoteTool],
  ["listed_kinds", () => []],
  ["endable_kinds", () => []],
  ["lock_error", () => ""]
];
function decodeRemoteAccess(body) {
  return decodeWith(body, "RemoteAccess", REMOTEACCESS_FIELDS);
}
var REMOTELOCK_FIELDS = [
  ["lock", () => false],
  ["brute_force", () => decodeBruteForce({}), decodeBruteForce],
  ["blocked", () => [], decodeBlockedAddress]
];
function decodeRemoteLock(body) {
  return decodeWith(body, "RemoteLock", REMOTELOCK_FIELDS);
}
var SESSIONEND_FIELDS = [
  ["session_id", null]
];
function decodeSessionEnd(body) {
  return decodeWith(body, "SessionEnd", SESSIONEND_FIELDS);
}
var SESSIONENDREQUESTED_FIELDS = [
  ["requested", () => true],
  ["session_id", () => ""]
];
function decodeSessionEndRequested(body) {
  return decodeWith(body, "SessionEndRequested", SESSIONENDREQUESTED_FIELDS);
}
var ADDRESSBLOCK_FIELDS = [
  ["ip", null],
  ["minutes", () => 60]
];
function decodeAddressBlock(body) {
  return decodeWith(body, "AddressBlock", ADDRESSBLOCK_FIELDS);
}
var SSHSETTINGSCHANGE_FIELDS = [
  ["level", () => null],
  ["remove_unreadable", () => []]
];
function decodeSshSettingsChange(body) {
  return decodeWith(body, "SshSettingsChange", SSHSETTINGSCHANGE_FIELDS);
}
var SSHKEYAPPROVAL_FIELDS = [
  ["fingerprint", null],
  ["users", () => []],
  ["label", () => ""]
];
function decodeSshKeyApproval(body) {
  return decodeWith(body, "SshKeyApproval", SSHKEYAPPROVAL_FIELDS);
}
var SSHKEYCHOICE_FIELDS = [
  ["fingerprint", null]
];
function decodeSshKeyChoice(body) {
  return decodeWith(body, "SshKeyChoice", SSHKEYCHOICE_FIELDS);
}
var SSHKEYREMOVAL_FIELDS = [
  ["user", null],
  ["fingerprint", null]
];
function decodeSshKeyRemoval(body) {
  return decodeWith(body, "SshKeyRemoval", SSHKEYREMOVAL_FIELDS);
}
var SSHKEYREMOVALREQUESTED_FIELDS = [
  ["requested", () => true]
];
function decodeSshKeyRemovalRequested(body) {
  return decodeWith(body, "SshKeyRemovalRequested", SSHKEYREMOVALREQUESTED_FIELDS);
}
var LISTSIZEACCEPTANCE_FIELDS = [
  ["list", null]
];
function decodeListSizeAcceptance(body) {
  return decodeWith(body, "ListSizeAcceptance", LISTSIZEACCEPTANCE_FIELDS);
}
var REMOTESETTINGSCHANGE_FIELDS = [
  ["lock", () => null],
  ["brute_force_enabled", () => null],
  ["brute_force_failures", () => null],
  ["brute_force_window_minutes", () => null],
  ["brute_force_block_minutes", () => null]
];
function decodeRemoteSettingsChange(body) {
  return decodeWith(body, "RemoteSettingsChange", REMOTESETTINGSCHANGE_FIELDS);
}
var ADDRESSUNBLOCK_FIELDS = [
  ["ip", null]
];
function decodeAddressUnblock(body) {
  return decodeWith(body, "AddressUnblock", ADDRESSUNBLOCK_FIELDS);
}
var FREEZE_FIELDS = [
  ["reason", () => ""],
  ["auto_release_seconds", () => 0]
];
function decodeFreeze(body) {
  return decodeWith(body, "Freeze", FREEZE_FIELDS);
}
var UNFREEZE_FIELDS = [
  ["by", () => "local"],
  ["release_code", () => ""],
  ["signature_hex", () => ""],
  ["command_id", () => ""],
  ["expires_at", () => 0],
  ["machine_id", () => ""]
];
function decodeUnfreeze(body) {
  return decodeWith(body, "Unfreeze", UNFREEZE_FIELDS);
}
var SHIELDSETTINGOPTION_FIELDS = [
  ["id", null],
  ["name", () => ""],
  ["status", () => ""],
  ["logo", () => ""],
  ["note", () => ""]
];
function decodeShieldSettingOption(body) {
  return decodeWith(body, "ShieldSettingOption", SHIELDSETTINGOPTION_FIELDS);
}
var SHIELDSETTINGFIELD_FIELDS = [
  ["key", null],
  ["kind", null],
  ["label", () => ""],
  ["help", () => ""],
  ["options", () => [], decodeShieldSettingOption],
  ["pattern", () => ""],
  ["guards_key_places", () => false]
];
function decodeShieldSettingField(body) {
  return decodeWith(body, "ShieldSettingField", SHIELDSETTINGFIELD_FIELDS);
}
var SHIELDSETTINGVALUES_FIELDS = [
  ["key", null],
  ["values", () => []]
];
function decodeShieldSettingValues(body) {
  return decodeWith(body, "ShieldSettingValues", SHIELDSETTINGVALUES_FIELDS);
}
var SHIELDSETTINGUNREAD_FIELDS = [
  ["option", null],
  ["text", () => ""],
  ["shown", () => ""],
  ["why", () => ""]
];
function decodeShieldSettingUnread(body) {
  return decodeWith(body, "ShieldSettingUnread", SHIELDSETTINGUNREAD_FIELDS);
}
var SHIELDSETTINGSFORM_FIELDS = [
  ["id", null],
  ["enabled", () => false],
  ["fields", () => [], decodeShieldSettingField],
  ["values", () => [], decodeShieldSettingValues],
  ["problems", () => []],
  ["unreadable", () => [], decodeShieldSettingUnread]
];
function decodeShieldSettingsForm(body) {
  return decodeWith(body, "ShieldSettingsForm", SHIELDSETTINGSFORM_FIELDS);
}
var SHIELDSETTINGSCHANGE_FIELDS = [
  ["enabled", () => null],
  ["values", () => [], decodeShieldSettingValues],
  ["remove_unreadable", () => [], decodeShieldSettingValues]
];
function decodeShieldSettingsChange(body) {
  return decodeWith(body, "ShieldSettingsChange", SHIELDSETTINGSCHANGE_FIELDS);
}
var NOTIFICATIONPOLICYCHANGE_FIELDS = [
  ["enabled", () => null],
  ["security", () => null],
  ["lifecycle", () => null],
  ["digest", () => null],
  ["watched", () => null],
  ["details", () => null],
  ["quiet_hours", () => null],
  ["per_minute", () => null],
  ["muted_agents", () => null],
  ["digest_minutes", () => null]
];
function decodeNotificationPolicyChange(body) {
  return decodeWith(body, "NotificationPolicyChange", NOTIFICATIONPOLICYCHANGE_FIELDS);
}
var NOTICE_FIELDS = [
  ["id", null],
  ["seq", () => 0],
  ["at", () => 0],
  ["category", () => ""],
  ["kind", () => ""],
  ["level", () => ""],
  ["title", () => ""],
  ["body", () => ""],
  ["detail", () => ""],
  ["agent", () => ""],
  ["agent_name", () => ""],
  ["instance", () => ""],
  ["project", () => ""],
  ["deliver", () => true],
  ["held", () => ""],
  ["delivery", () => ""]
];
function decodeNotice(body) {
  return decodeWith(body, "Notice", NOTICE_FIELDS);
}
var NOTIFICATIONFEED_FIELDS = [
  ["top", () => 0],
  ["delivered", () => 0],
  ["holder", () => ""],
  ["notices", () => [], decodeNotice]
];
function decodeNotificationFeed(body) {
  return decodeWith(body, "NotificationFeed", NOTIFICATIONFEED_FIELDS);
}
var LEASEREQUEST_FIELDS = [
  ["holder", null],
  ["seconds", () => 0]
];
function decodeLeaseRequest(body) {
  return decodeWith(body, "LeaseRequest", LEASEREQUEST_FIELDS);
}
var NOTIFICATIONLEASE_FIELDS = [
  ["holder", () => ""],
  ["seconds", () => 0],
  ["until", () => null],
  ["delivered", () => 0]
];
function decodeNotificationLease(body) {
  return decodeWith(body, "NotificationLease", NOTIFICATIONLEASE_FIELDS);
}
var DELIVEREDMARK_FIELDS = [
  ["seq", null]
];
function decodeDeliveredMark(body) {
  return decodeWith(body, "DeliveredMark", DELIVEREDMARK_FIELDS);
}
var DELIVEREDCURSOR_FIELDS = [
  ["delivered", () => 0]
];
function decodeDeliveredCursor(body) {
  return decodeWith(body, "DeliveredCursor", DELIVEREDCURSOR_FIELDS);
}
var NOTIFIERSTATE_FIELDS = [
  ["kind", () => "none"],
  ["available", () => false],
  ["permission", () => "unknown"],
  ["detail", () => ""],
  ["settings", () => ""],
  ["settings_label", () => ""],
  ["can_ask", () => false],
  ["screen_hidden", () => false]
];
function decodeNotifierState(body) {
  return decodeWith(body, "NotifierState", NOTIFIERSTATE_FIELDS);
}
var NOTIFICATIONDELIVERY_FIELDS = [
  ["outcome", () => "not-shown"],
  ["detail", () => ""]
];
function decodeNotificationDelivery(body) {
  return decodeWith(body, "NotificationDelivery", NOTIFICATIONDELIVERY_FIELDS);
}
var NOTIFICATIONTEST_FIELDS = [
  ["sent", () => false],
  ["delivery", () => decodeNotificationDelivery({}), decodeNotificationDelivery],
  ["notifier", () => decodeNotifierState({}), decodeNotifierState]
];
function decodeNotificationTest(body) {
  return decodeWith(body, "NotificationTest", NOTIFICATIONTEST_FIELDS);
}
var DECODERS2 = {
  Health: decodeHealth,
  Finding: decodeFinding,
  Verdict: decodeVerdict,
  CheckRequest: decodeCheckRequest,
  AskChoice: decodeAskChoice,
  Ask: decodeAsk,
  AskRequest: decodeAskRequest,
  AskAnswer: decodeAskAnswer,
  Approval: decodeApproval,
  ApprovalAnswer: decodeApprovalAnswer,
  ApprovalChallenge: decodeApprovalChallenge,
  Pairing: decodePairing,
  PairingRequest: decodePairingRequest,
  ShieldRow: decodeShieldRow,
  ShieldSection: decodeShieldSection,
  ShieldOption: decodeShieldOption,
  ShieldStatus: decodeShieldStatus,
  SshKey: decodeSshKey,
  SshLogin: decodeSshLogin,
  SshUnreadable: decodeSshUnreadable,
  SshNote: decodeSshNote,
  SshControl: decodeSshControl,
  SshOrganisation: decodeSshOrganisation,
  SshApproval: decodeSshApproval,
  FreezeStatus: decodeFreezeStatus,
  SshAccessStatus: decodeSshAccessStatus,
  ProtectionState: decodeProtectionState,
  ProtectionChange: decodeProtectionChange,
  ListingAccepted: decodeListingAccepted,
  NotificationPolicy: decodeNotificationPolicy,
  Event: decodeEvent,
  Job: decodeJob,
  HookAnswer: decodeHookAnswer,
  ErrorBody: decodeErrorBody,
  CategorySetting: decodeCategorySetting,
  CategoryChange: decodeCategoryChange,
  Settings: decodeSettings,
  SettingsChange: decodeSettingsChange,
  PromptTextDeleted: decodePromptTextDeleted,
  Agent: decodeAgent,
  AgentProtection: decodeAgentProtection,
  AgentAction: decodeAgentAction,
  AgentInstance: decodeAgentInstance,
  AgentHookSession: decodeAgentHookSession,
  AgentCoverage: decodeAgentCoverage,
  AgentHooksChanged: decodeAgentHooksChanged,
  AgentProblem: decodeAgentProblem,
  AgentProfile: decodeAgentProfile,
  AgentProcess: decodeAgentProcess,
  AgentFacet: decodeAgentFacet,
  AgentHistoryFacets: decodeAgentHistoryFacets,
  AgentInstructionFile: decodeAgentInstructionFile,
  AgentScopeSettings: decodeAgentScopeSettings,
  AgentMcpServer: decodeAgentMcpServer,
  AgentProfileDetail: decodeAgentProfileDetail,
  AttachedAgent: decodeAttachedAgent,
  AgentAttachCoverage: decodeAgentAttachCoverage,
  AgentProtectAll: decodeAgentProtectAll,
  ConnectedAgent: decodeConnectedAgent,
  AgentUnprotectedRun: decodeAgentUnprotectedRun,
  ExportedInstance: decodeExportedInstance,
  AgentMapTerm: decodeAgentMapTerm,
  AgentMapSource: decodeAgentMapSource,
  AgentMapProfiles: decodeAgentMapProfiles,
  AgentMapScope: decodeAgentMapScope,
  AgentMapLaunch: decodeAgentMapLaunch,
  AgentMapEvent: decodeAgentMapEvent,
  AgentMapCoverage: decodeAgentMapCoverage,
  AgentMapInstalled: decodeAgentMapInstalled,
  AgentMapEntry: decodeAgentMapEntry,
  AgentMap: decodeAgentMap,
  ConversationTurn: decodeConversationTurn,
  FindingConversation: decodeFindingConversation,
  KeptPrompt: decodeKeptPrompt,
  PromptTextState: decodePromptTextState,
  WatchSuggestion: decodeWatchSuggestion,
  TierProgress: decodeTierProgress,
  GraphSyncProgress: decodeGraphSyncProgress,
  LookupSource: decodeLookupSource,
  ThreatStatus: decodeThreatStatus,
  ThreatMatch: decodeThreatMatch,
  CommunityStats: decodeCommunityStats,
  GraphCount: decodeGraphCount,
  GraphRow: decodeGraphRow,
  GraphPage: decodeGraphPage,
  CommunityStanding: decodeCommunityStanding,
  ThreatRule: decodeThreatRule,
  ShieldAddition: decodeShieldAddition,
  ShieldAdditionInfo: decodeShieldAdditionInfo,
  AdditionChange: decodeAdditionChange,
  ActivityFinding: decodeActivityFinding,
  ActivityEntry: decodeActivityEntry,
  OverviewEnforcer: decodeOverviewEnforcer,
  OverviewHealthItem: decodeOverviewHealthItem,
  Overview: decodeOverview,
  LocalThreat: decodeLocalThreat,
  LocalEvent: decodeLocalEvent,
  LocalSession: decodeLocalSession,
  LocalGraph: decodeLocalGraph,
  ShieldEventFact: decodeShieldEventFact,
  ShieldEventStep: decodeShieldEventStep,
  ShieldEventSession: decodeShieldEventSession,
  ShieldEvent: decodeShieldEvent,
  ProtectedItem: decodeProtectedItem,
  FileRefusal: decodeFileRefusal,
  FileChange: decodeFileChange,
  SandboxLayer: decodeSandboxLayer,
  SandboxLaunch: decodeSandboxLaunch,
  SandboxAgent: decodeSandboxAgent,
  SandboxApp: decodeSandboxApp,
  SandboxStatus: decodeSandboxStatus,
  ProtectRequest: decodeProtectRequest,
  OpenInSandbox: decodeOpenInSandbox,
  SandboxOpened: decodeSandboxOpened,
  Permission: decodePermission,
  PermissionChange: decodePermissionChange,
  AskHeldBack: decodeAskHeldBack,
  CataloguePermission: decodeCataloguePermission,
  PermissionRule: decodePermissionRule,
  FolderRule: decodeFolderRule,
  UnreadRule: decodeUnreadRule,
  OpenPlace: decodeOpenPlace,
  RestartNeeded: decodeRestartNeeded,
  NamedRule: decodeNamedRule,
  ScopeAgent: decodeScopeAgent,
  PermissionCatalogue: decodePermissionCatalogue,
  PermissionClear: decodePermissionClear,
  FolderSet: decodeFolderSet,
  FolderClear: decodeFolderClear,
  OpenPlaceChange: decodeOpenPlaceChange,
  AgentStop: decodeAgentStop,
  AddressInfo: decodeAddressInfo,
  DiskUse: decodeDiskUse,
  MemoryUse: decodeMemoryUse,
  NetworkInterface: decodeNetworkInterface,
  Battery: decodeBattery,
  SystemStatus: decodeSystemStatus,
  AppConnection: decodeAppConnection,
  AppTraffic: decodeAppTraffic,
  NetworkTraffic: decodeNetworkTraffic,
  PublicList: decodePublicList,
  BruteForce: decodeBruteForce,
  AutoBlock: decodeAutoBlock,
  BlockedAddress: decodeBlockedAddress,
  FailedLogin: decodeFailedLogin,
  ProgramSignature: decodeProgramSignature,
  ExposedListener: decodeExposedListener,
  StartupItem: decodeStartupItem,
  TamperStatus: decodeTamperStatus,
  ExposureView: decodeExposureView,
  PostureCheck: decodePostureCheck,
  PostureView: decodePostureView,
  PostureFix: decodePostureFix,
  PostureFixes: decodePostureFixes,
  PostureRefreshRequested: decodePostureRefreshRequested,
  TamperGuardChange: decodeTamperGuardChange,
  TamperGuardState: decodeTamperGuardState,
  EnforcerStatus: decodeEnforcerStatus,
  GraphState: decodeGraphState,
  BlockedName: decodeBlockedName,
  NetworkAlert: decodeNetworkAlert,
  NetworkOverview: decodeNetworkOverview,
  RemoteWho: decodeRemoteWho,
  RemoteProcess: decodeRemoteProcess,
  RemoteSession: decodeRemoteSession,
  RemoteAlert: decodeRemoteAlert,
  RemoteService: decodeRemoteService,
  RemoteTool: decodeRemoteTool,
  RemoteAccess: decodeRemoteAccess,
  RemoteLock: decodeRemoteLock,
  SessionEnd: decodeSessionEnd,
  SessionEndRequested: decodeSessionEndRequested,
  AddressBlock: decodeAddressBlock,
  SshSettingsChange: decodeSshSettingsChange,
  SshKeyApproval: decodeSshKeyApproval,
  SshKeyChoice: decodeSshKeyChoice,
  SshKeyRemoval: decodeSshKeyRemoval,
  SshKeyRemovalRequested: decodeSshKeyRemovalRequested,
  ListSizeAcceptance: decodeListSizeAcceptance,
  RemoteSettingsChange: decodeRemoteSettingsChange,
  AddressUnblock: decodeAddressUnblock,
  Freeze: decodeFreeze,
  Unfreeze: decodeUnfreeze,
  ShieldSettingOption: decodeShieldSettingOption,
  ShieldSettingField: decodeShieldSettingField,
  ShieldSettingValues: decodeShieldSettingValues,
  ShieldSettingUnread: decodeShieldSettingUnread,
  ShieldSettingsForm: decodeShieldSettingsForm,
  ShieldSettingsChange: decodeShieldSettingsChange,
  NotificationPolicyChange: decodeNotificationPolicyChange,
  Notice: decodeNotice,
  NotificationFeed: decodeNotificationFeed,
  LeaseRequest: decodeLeaseRequest,
  NotificationLease: decodeNotificationLease,
  DeliveredMark: decodeDeliveredMark,
  DeliveredCursor: decodeDeliveredCursor,
  NotifierState: decodeNotifierState,
  NotificationDelivery: decodeNotificationDelivery,
  NotificationTest: decodeNotificationTest
};

// ../../plugins/blackbox/sdk/typescript/dist/arguments.js
function words(name, value) {
  if (!Array.isArray(value) || !value.every((each) => typeof each === "string")) {
    throw new TypeError(`${name} is an array of words, not ${describe(value)}`);
  }
  return [...value];
}
function listsByKey(name, value) {
  if (value === void 0)
    return [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`${name} is a mapping of a key to its words, not ${describe(value)}`);
  }
  return Object.entries(value).map(([key, each]) => ({ key, values: words(`${name}[${JSON.stringify(key)}]`, each) }));
}
function aSwitch(name, value) {
  if (typeof value !== "boolean")
    throw new TypeError(`${name} is true or false, not ${describe(value)}`);
  return value;
}
function describe(value) {
  return value === null ? "null" : Array.isArray(value) ? "an array" : typeof value;
}

// ../../plugins/blackbox/sdk/typescript/dist/generated/models.js
var ROUTES = [
  { method: "GET", path: "/api/v1/health", operation: "health.get", scopes: ["owner", "agent", "unidentified", "viewer"], changes: false, mayHold: false, response: "Health" },
  { method: "POST", path: "/api/v1/check", operation: "check.run", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "Verdict" },
  { method: "GET", path: "/api/v1/findings", operation: "findings.recent", scopes: ["owner", "agent", "viewer"], changes: false, mayHold: false, response: "Finding" },
  { method: "GET", path: "/api/v1/findings/{id}", operation: "findings.get", scopes: ["owner", "agent", "viewer"], changes: false, mayHold: false, response: "Finding" },
  { method: "GET", path: "/api/v1/findings/occurrences/{id}", operation: "findings.occurrence", scopes: ["owner"], changes: false, mayHold: false, response: "FindingConversation" },
  { method: "GET", path: "/api/v1/local-graph", operation: "findings.local_graph", scopes: ["owner"], changes: false, mayHold: false, response: "LocalGraph" },
  { method: "GET", path: "/api/v1/findings/occurrences/{id}/watch", operation: "findings.watch", scopes: ["owner"], changes: false, mayHold: false, response: "WatchSuggestion" },
  { method: "GET", path: "/api/v1/activity", operation: "activity.recent", scopes: ["owner"], changes: false, mayHold: false, response: "ActivityEntry" },
  { method: "GET", path: "/api/v1/overview", operation: "overview.get", scopes: ["owner"], changes: false, mayHold: false, response: "Overview" },
  { method: "GET", path: "/api/v1/events", operation: "events.read", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Event" },
  { method: "GET", path: "/api/v1/approvals", operation: "approvals.waiting", scopes: ["owner"], changes: false, mayHold: false, response: "Approval" },
  { method: "GET", path: "/api/v1/approvals/{id}", operation: "approvals.get", scopes: ["owner"], changes: false, mayHold: false, response: "Approval" },
  { method: "POST", path: "/api/v1/approvals/{id}/answer", operation: "approvals.answer", scopes: ["owner"], changes: true, mayHold: false, response: "Approval" },
  { method: "POST", path: "/api/v1/approvals/{id}/challenge", operation: "approvals.challenge", scopes: ["owner"], changes: true, mayHold: false, response: "ApprovalChallenge" },
  { method: "POST", path: "/api/v1/approvals/{id}/confirm", operation: "approvals.confirm", scopes: ["owner"], changes: true, mayHold: false, response: "Approval" },
  { method: "GET", path: "/api/v1/pairing", operation: "approvals.pairing", scopes: ["owner"], changes: false, mayHold: false, response: "Pairing" },
  { method: "POST", path: "/api/v1/pairing", operation: "approvals.pair", scopes: ["owner"], changes: true, mayHold: true, response: "Pairing" },
  { method: "GET", path: "/api/v1/permissions", operation: "permissions.list", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Permission" },
  { method: "POST", path: "/api/v1/permissions", operation: "permissions.set", scopes: ["owner"], changes: true, mayHold: true, response: "Permission" },
  { method: "GET", path: "/api/v1/permissions/catalogue", operation: "permissions.catalogue", scopes: ["owner"], changes: false, mayHold: false, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/clear", operation: "permissions.clear", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/folders", operation: "permissions.folders_set", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/folders/clear", operation: "permissions.folders_clear", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/open-places", operation: "permissions.open_place_accept", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/open-places/clear", operation: "permissions.open_place_clear", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/restart-needed/stop", operation: "permissions.stop_for_restart", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "GET", path: "/api/v1/asks/held-back", operation: "permissions.held_back", scopes: ["owner"], changes: false, mayHold: false, response: "AskHeldBack" },
  { method: "GET", path: "/api/v1/asks", operation: "permissions.requests", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Ask" },
  { method: "POST", path: "/api/v1/asks", operation: "permissions.request", scopes: ["agent"], changes: true, mayHold: false, response: "Ask" },
  { method: "POST", path: "/api/v1/asks/{id}/answer", operation: "permissions.answer", scopes: ["owner"], changes: true, mayHold: true, response: "Ask" },
  { method: "GET", path: "/api/v1/agents", operation: "agents.list", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "Agent" },
  { method: "GET", path: "/api/v1/agents/instances", operation: "agents.instances", scopes: ["owner", "agent", "viewer"], changes: false, mayHold: false, response: "AgentInstance" },
  { method: "GET", path: "/api/v1/agents/history/facets", operation: "agents.history_facets", scopes: ["owner"], changes: false, mayHold: false, response: "AgentHistoryFacets" },
  { method: "GET", path: "/api/v1/agents/instances/{id}", operation: "agents.instance", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentInstance" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/prompts", operation: "agents.kept_prompt", scopes: ["owner"], changes: false, mayHold: false, response: "KeptPrompt" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/kept-prompts", operation: "agents.kept_prompts", scopes: ["owner"], changes: false, mayHold: false, response: "KeptPrompt" },
  { method: "GET", path: "/api/v1/agents/prompt-text", operation: "agents.prompt_text", scopes: ["owner"], changes: false, mayHold: false, response: "PromptTextState" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/actions", operation: "agents.instance_actions", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentAction" },
  { method: "GET", path: "/api/v1/agents/profiles", operation: "agents.profiles", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProfile" },
  { method: "GET", path: "/api/v1/agents/profiles/detail", operation: "agents.profile", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProfileDetail" },
  { method: "GET", path: "/api/v1/agents/processes/{id}", operation: "agents.process", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProcess" },
  { method: "GET", path: "/api/v1/agents/coverage", operation: "agents.coverage", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "AgentCoverage" },
  { method: "POST", path: "/api/v1/agents/coverage/{id}/hooks", operation: "agents.set_hooks", scopes: ["owner"], changes: true, mayHold: true, response: "AgentHooksChanged" },
  { method: "GET", path: "/api/v1/agents/unprotected", operation: "agents.unprotected", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "AgentUnprotectedRun" },
  { method: "POST", path: "/api/v1/agents/{id}/protection", operation: "agents.protect", scopes: ["owner"], changes: true, mayHold: true, response: "Agent" },
  { method: "POST", path: "/api/v1/agents/{id}/forget", operation: "agents.forget", scopes: ["owner"], changes: true, mayHold: true, response: "Agent" },
  { method: "GET", path: "/api/v1/agents/map", operation: "agents.map", scopes: ["owner"], changes: false, mayHold: false, response: "AgentMap" },
  { method: "GET", path: "/api/v1/agents/connected", operation: "agents.connected", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ConnectedAgent" },
  { method: "GET", path: "/api/v1/agents/attach-coverage", operation: "agents.attach_coverage", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "AgentAttachCoverage" },
  { method: "POST", path: "/api/v1/agents/protect-all", operation: "agents.protect_all", scopes: ["owner"], changes: true, mayHold: false, response: "AgentProtectAll" },
  { method: "POST", path: "/api/v1/agents/rescan", operation: "agents.rescan", scopes: ["owner"], changes: true, mayHold: false, response: "Job" },
  { method: "GET", path: "/api/v1/shields", operation: "shields.list", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldStatus" },
  { method: "GET", path: "/api/v1/shields/{id}", operation: "shields.get", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldStatus" },
  { method: "GET", path: "/api/v1/shields/{id}/events", operation: "shields.events", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldEvent" },
  { method: "GET", path: "/api/v1/shields/{id}/event", operation: "shields.event", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldEvent" },
  { method: "GET", path: "/api/v1/shields/{id}/additions", operation: "shields.additions", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldAdditionInfo" },
  { method: "GET", path: "/api/v1/shields/{id}/addition", operation: "shields.addition", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldAddition" },
  { method: "POST", path: "/api/v1/shields/{id}/addition", operation: "shields.change_addition", scopes: ["owner"], changes: true, mayHold: true, response: "ShieldAddition" },
  { method: "GET", path: "/api/v1/shields/network-shield/ssh", operation: "shields.network.ssh", scopes: ["owner"], changes: false, mayHold: false, response: "SshAccessStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "FreezeStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/system", operation: "shields.network.system", scopes: ["owner"], changes: false, mayHold: false, response: "SystemStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/traffic", operation: "shields.network.traffic", scopes: ["owner"], changes: false, mayHold: false, response: "NetworkTraffic" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/settings", operation: "shields.network.ssh_settings", scopes: ["owner"], changes: true, mayHold: true, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/approve", operation: "shields.network.approve_key", scopes: ["owner"], changes: true, mayHold: true, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/unapprove", operation: "shields.network.unapprove_key", scopes: ["owner"], changes: true, mayHold: false, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/remove", operation: "shields.network.remove_key", scopes: ["owner"], changes: true, mayHold: false, response: "SshKeyRemovalRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze_machine", scopes: ["owner"], changes: true, mayHold: false, response: "FreezeStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/freeze/lift", operation: "shields.network.unfreeze", scopes: ["owner"], changes: true, mayHold: true, response: "FreezeStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/lists", operation: "shields.network.lists", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "PublicList" },
  { method: "POST", path: "/api/v1/shields/network-shield/lists/accept-size", operation: "shields.network.accept_list_size", scopes: ["owner"], changes: true, mayHold: true, response: "PublicList" },
  { method: "GET", path: "/api/v1/shields/network-shield/remote", operation: "shields.network.remote", scopes: ["owner"], changes: false, mayHold: false, response: "RemoteAccess" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/settings", operation: "shields.network.remote_settings", scopes: ["owner"], changes: true, mayHold: true, response: "RemoteLock" },
  { method: "GET", path: "/api/v1/shields/network-shield/overview", operation: "shields.network.overview", scopes: ["owner"], changes: false, mayHold: false, response: "NetworkOverview" },
  { method: "GET", path: "/api/v1/shields/network-shield/exposure", operation: "shields.network.exposure", scopes: ["owner"], changes: false, mayHold: false, response: "ExposureView" },
  { method: "GET", path: "/api/v1/shields/network-shield/posture", operation: "shields.network.posture", scopes: ["owner"], changes: false, mayHold: false, response: "PostureView" },
  { method: "POST", path: "/api/v1/shields/network-shield/posture/fix", operation: "shields.network.posture_fix", scopes: ["owner"], changes: true, mayHold: true, response: "PostureFixes" },
  { method: "POST", path: "/api/v1/shields/network-shield/posture/refresh", operation: "shields.network.posture_refresh", scopes: ["owner"], changes: true, mayHold: false, response: "PostureRefreshRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/tamper-guard", operation: "shields.network.tamper_guard", scopes: ["owner"], changes: true, mayHold: true, response: "TamperGuardState" },
  { method: "GET", path: "/api/v1/shields/network-shield/address", operation: "shields.network.address", scopes: ["owner"], changes: false, mayHold: false, response: "AddressInfo" },
  { method: "GET", path: "/api/v1/shields/network-shield/blocks", operation: "shields.network.blocks", scopes: ["owner"], changes: false, mayHold: false, response: "BlockedName" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/sessions/end", operation: "shields.network.end_session", scopes: ["owner"], changes: true, mayHold: false, response: "SessionEndRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/block", operation: "shields.network.block_address", scopes: ["owner"], changes: true, mayHold: false, response: "RemoteLock" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/unblock", operation: "shields.network.unblock", scopes: ["owner"], changes: true, mayHold: true, response: "RemoteLock" },
  { method: "GET", path: "/api/v1/shields/file-shield/protected", operation: "shields.files.protected", scopes: ["owner"], changes: false, mayHold: false, response: "ProtectedItem" },
  { method: "POST", path: "/api/v1/shields/file-shield/protected", operation: "shields.files.protect", scopes: ["owner"], changes: true, mayHold: false, response: "ProtectedItem" },
  { method: "POST", path: "/api/v1/shields/file-shield/protected/remove", operation: "shields.files.unprotect", scopes: ["owner"], changes: true, mayHold: true, response: "ProtectedItem" },
  { method: "GET", path: "/api/v1/shields/file-shield/refusals", operation: "shields.files.refusals", scopes: ["owner"], changes: false, mayHold: false, response: "FileRefusal" },
  { method: "GET", path: "/api/v1/shields/file-shield/changes", operation: "shields.files.changes", scopes: ["owner"], changes: false, mayHold: false, response: "FileChange" },
  { method: "GET", path: "/api/v1/shields/file-shield/sandbox", operation: "shields.files.sandbox", scopes: ["owner"], changes: false, mayHold: false, response: "SandboxStatus" },
  { method: "POST", path: "/api/v1/shields/file-shield/sandbox/open", operation: "shields.files.open", scopes: ["owner"], changes: true, mayHold: false, response: "SandboxOpened" },
  { method: "GET", path: "/api/v1/threats", operation: "threats.status", scopes: ["owner", "agent", "unidentified", "viewer"], changes: false, mayHold: false, response: "ThreatStatus" },
  { method: "GET", path: "/api/v1/threats/lookup", operation: "threats.lookup", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "ThreatMatch" },
  { method: "GET", path: "/api/v1/threats/rules/{id}", operation: "threats.rule", scopes: ["owner"], changes: false, mayHold: false, response: "ThreatRule" },
  { method: "GET", path: "/api/v1/threats/browse", operation: "threats.browse", scopes: ["owner"], changes: false, mayHold: false, response: "GraphPage" },
  { method: "GET", path: "/api/v1/threats/community", operation: "threats.community", scopes: ["owner"], changes: false, mayHold: false, response: "CommunityStats" },
  { method: "POST", path: "/api/v1/threats/sync", operation: "threats.sync", scopes: ["owner"], changes: true, mayHold: false, response: "Job" },
  { method: "GET", path: "/api/v1/jobs/{id}", operation: "jobs.get", scopes: ["owner"], changes: false, mayHold: false, response: "Job" },
  { method: "POST", path: "/api/v1/hooks/event", operation: "hooks.event", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "HookAnswer" },
  { method: "GET", path: "/api/v1/protection", operation: "protection.get", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ProtectionState" },
  { method: "POST", path: "/api/v1/protection", operation: "protection.set", scopes: ["owner"], changes: true, mayHold: true, response: "ProtectionState" },
  { method: "POST", path: "/api/v1/threats/accept-listing", operation: "threats.accept_listing", scopes: ["owner"], changes: true, mayHold: true, response: "ListingAccepted" },
  { method: "GET", path: "/api/v1/settings", operation: "settings.get", scopes: ["owner"], changes: false, mayHold: false, response: "Settings" },
  { method: "GET", path: "/api/v1/shields/{id}/settings", operation: "shields.settings", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldSettingsForm" },
  { method: "POST", path: "/api/v1/shields/{id}/settings", operation: "shields.update_settings", scopes: ["owner"], changes: true, mayHold: true, response: "ShieldSettingsForm" },
  { method: "POST", path: "/api/v1/settings", operation: "settings.update", scopes: ["owner"], changes: true, mayHold: true, response: "Settings" },
  { method: "POST", path: "/api/v1/settings/prompt-text/delete", operation: "settings.delete_prompt_text", scopes: ["owner"], changes: true, mayHold: false, response: "PromptTextDeleted" },
  { method: "GET", path: "/api/v1/settings/history/export", operation: "settings.export_history", scopes: ["owner"], changes: false, mayHold: false, response: "ExportedInstance" },
  { method: "GET", path: "/api/v1/notifications/feed", operation: "notifications.feed", scopes: ["owner"], changes: false, mayHold: false, response: "NotificationFeed" },
  { method: "POST", path: "/api/v1/notifications/lease", operation: "notifications.lease", scopes: ["owner"], changes: true, mayHold: true, response: "NotificationLease" },
  { method: "POST", path: "/api/v1/notifications/delivered", operation: "notifications.delivered", scopes: ["owner"], changes: true, mayHold: true, response: "DeliveredCursor" },
  { method: "GET", path: "/api/v1/notifications/notifier", operation: "notifications.notifier", scopes: ["owner"], changes: false, mayHold: false, response: "NotifierState" },
  { method: "POST", path: "/api/v1/notifications/test", operation: "notifications.test", scopes: ["owner"], changes: true, mayHold: false, response: "NotificationTest" },
  { method: "POST", path: "/api/v1/notifications/allow", operation: "notifications.allow", scopes: ["owner"], changes: true, mayHold: false, response: "NotifierState" }
];

// ../../plugins/blackbox/sdk/typescript/dist/wire.js
var HELD = 428;

// ../../plugins/blackbox/sdk/typescript/dist/namespaces.js
var POLL_MS2 = 500;
var BY_OPERATION = new Map(ROUTES.map((route) => [route.operation, route]));
function op(operation, id) {
  const route = BY_OPERATION.get(operation);
  if (!route)
    throw new Error(`no v1 operation ${operation}`);
  if (route.path.includes("{id}") !== (id !== void 0))
    throw new Error(`${operation} ${id === void 0 ? "needs" : "takes no"} id`);
  return {
    method: route.method,
    path: id === void 0 ? route.path : route.path.replace("{id}", encodeURIComponent(String(id))),
    response: route.response
  };
}
var PATTERNS = ROUTES.map((route) => ({
  route,
  pattern: new RegExp("^" + route.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace("\\{id\\}", "[^/]+") + "$")
}));
function ownerOnly(method, path6) {
  const scopes = PATTERNS.filter(({ route, pattern }) => route.method === method && pattern.test(path6)).map(({ route }) => route.scopes);
  return scopes.length > 0 && scopes.every((each) => !each.includes("agent"));
}
function decoded(target, body) {
  const decode = DECODERS2[target.response];
  if (!decode)
    throw new EngineError(`no decoder for ${target.response}`);
  return decode(body);
}
var PageNotFollowable = class extends Error {
  name = "PageNotFollowable";
};
function makePage(items, nextCursor, total, fetch2, instead = "") {
  const self = {
    items,
    nextCursor,
    total,
    nextPage: async () => {
      if (nextCursor === null)
        return null;
      if (!fetch2)
        throw new PageNotFollowable(instead || "this page was not read from a list the client can ask again");
      return fetch2(nextCursor);
    },
    async *iterAll() {
      const seen = /* @__PURE__ */ new Set();
      for (let current = self; current; current = await current.nextPage()) {
        yield* current.items;
        if (current.nextCursor !== null && seen.has(current.nextCursor)) {
          throw new EngineError(`the engine gave the cursor ${JSON.stringify(current.nextCursor)} twice`);
        }
        if (current.nextCursor !== null)
          seen.add(current.nextCursor);
      }
    }
  };
  return self;
}
var Change = class {
  applied;
  value;
  approval;
  ask;
  resend;
  replayed;
  constructor(applied, value, approval, ask, resend, replayed = false) {
    this.applied = applied;
    this.value = value;
    this.approval = approval;
    this.ask = ask;
    this.resend = resend;
    this.replayed = replayed;
  }
  /** Wait for the person: resend the same change once they said yes; throw `ApprovalDenied` or
   * `ApprovalExpired` when they said no or it ran out; resolve to this held change when time is up. */
  async wait(options2 = {}) {
    if (this.applied || !this.approval || !this.ask || !this.resend)
      return this;
    const deadline = Date.now() + (options2.timeoutMs ?? 12e4);
    for (; ; ) {
      const { state } = await this.ask(this.approval.id);
      if (state === "approved")
        return this.resend();
      if (state === "denied")
        throw new ApprovalDenied(`the person refused: ${this.approval.summary ?? ""}`);
      if (state === "expired")
        throw new ApprovalExpired(`nobody answered in time: ${this.approval.summary ?? ""}`);
      if (Date.now() >= deadline)
        return this;
      await new Promise((done) => setTimeout(done, options2.pollMs ?? POLL_MS2));
    }
  }
};
function query(values) {
  return Object.fromEntries(Object.entries(values).filter(([, value]) => value !== null && value !== void 0).map(([key, value]) => [key, String(value)]));
}
function page(answer, target, fetch2) {
  const body = answer.body ?? {};
  const items = (Array.isArray(body.items) ? body.items : []).map((item) => decoded(target, item));
  return makePage(items, body.next_cursor ?? null, typeof body.total === "number" && Number.isInteger(body.total) ? body.total : null, fetch2);
}
var Namespace = class {
  c;
  constructor(c) {
    this.c = c;
  }
  /** One read. WHY the longer timeout: a read that waits (a long-poll: `wait` seconds in its query) is answered only once
   * something changes or the wait is up, so its own timeout is that wait plus the client's (as the event stream's read
   * is), for every such read at once. */
  read(target, values) {
    const wait = Number(values.wait ?? 0);
    const own = this.c.options?.timeoutMs;
    const timeoutMs = wait > 0 && own !== void 0 ? wait * 1e3 + own : void 0;
    return this.c.request(target.method, target.path, { query: query(values), ...timeoutMs ? { timeoutMs } : {} });
  }
  async fetchOne(target, values = {}) {
    return decoded(target, (await this.read(target, values)).body);
  }
  async fetchPage(target, values = {}) {
    return page(await this.read(target, values), target, (cursor) => this.fetchPage(target, { ...values, cursor }));
  }
  async post(target, body) {
    return decoded(target, (await this.c.request(target.method, target.path, { body })).body);
  }
  async change(target, body, many = false) {
    const answer = await this.c.request(target.method, target.path, { body });
    if (answer.status === HELD) {
      const approval = decodeApproval(answer.body?.approval);
      return new Change(false, null, approval, (id) => this.fetchOne(op("approvals.get", id)), () => this.change(target, body, many));
    }
    return new Change(true, many ? page(answer, target) : decoded(target, answer.body), null, void 0, void 0, answer.replayed === true);
  }
};
var AgentFindings = class extends Namespace {
  list(options2 = {}) {
    return this.fetchPage(op("findings.recent"), { limit: options2.limit ?? 20, cursor: options2.cursor });
  }
  get(id) {
    return this.fetchOne(op("findings.get", id));
  }
};
var Findings = class extends AgentFindings {
  /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
   * program (else `ScopeRefused`). Owner only; every read is audited first. */
  occurrence(occurrence, options2 = {}) {
    return this.fetchOne(op("findings.occurrence", occurrence), { include: options2.conversation ? "conversation" : void 0 });
  }
  /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
  watchSuggestion(occurrence) {
    return this.fetchOne(op("findings.watch", occurrence));
  }
};
var AgentAsks = class extends Namespace {
  list() {
    return this.fetchPage(op("permissions.requests"));
  }
  /** Ask the person for a permission this agent does not have. */
  request(capability, options2 = {}) {
    return this.post(op("permissions.request"), { capability, what: options2.what ?? "", reason: options2.reason ?? "" });
  }
};
var Asks = class extends AgentAsks {
  /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
   * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
  answer(askId, answer, options2 = {}) {
    return this.change(op("permissions.answer", askId), { answer, project: options2.project === true });
  }
  /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
  heldBack() {
    return this.fetchPage(op("permissions.held_back"));
  }
};
var AgentPermissions = class extends Namespace {
  asks;
  /** @internal `asks`: the person's client passes the owner's part (`Permissions`). */
  constructor(c, asks = new AgentAsks(c)) {
    super(c);
    this.asks = asks;
  }
  list(options2 = {}) {
    return this.fetchPage(op("permissions.list"), { agent: options2.agent });
  }
};
var Permissions = class extends AgentPermissions {
  constructor(c) {
    super(c, new Asks(c));
  }
  /** Tightening applies at once; loosening resolves to a held change. */
  set(capability, mode2, options2 = {}) {
    return this.change(op("permissions.set"), {
      capability,
      mode: mode2,
      agents: options2.agents ?? [],
      project: options2.project ?? null,
      ...options2.ports?.length ? { ports: options2.ports } : {}
    }, true);
  }
  /** The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a
   * restart and the lists no setting relaxes — for every agent, or one agent and/or one project. */
  catalogue(options2 = {}) {
    return this.fetchOne(op("permissions.catalogue"), { agent: options2.agent, project: options2.project });
  }
  /** Remove one rule (by its words, or an unreadable stored row by `row`); removing a block waits for the person. */
  clear(rule) {
    return this.change(op("permissions.clear"), rule);
  }
  /** Keep folder `path` from agents: `none` (no read, no write) or `read` (read only), for one agent and/or one
   * project ("" = every one). A new rule and a narrowing apply at once; a widening (none -> read) waits for the person. */
  setFolder(path6, access, scope = {}) {
    return this.change(op("permissions.folders_set"), { path: path6, access, agent: scope.agent ?? "", project: scope.project ?? "" });
  }
  clearFolder(rule) {
    return this.change(op("permissions.folders_clear"), rule);
  }
  /** Accept a place this machine could not close to agents as open (that waits for the person). */
  acceptOpenPlace(place) {
    return this.change(op("permissions.open_place_accept"), place);
  }
  clearOpenPlace(place) {
    return this.change(op("permissions.open_place_clear"), place);
  }
};
var Threats = class extends Namespace {
  status() {
    return this.fetchOne(op("threats.status"));
  }
  /** What the graph says about one exact value (a domain, an address, a package). */
  lookup(value) {
    return this.fetchOne(op("threats.lookup"), { value });
  }
};
var OwnerThreats = class extends Threats {
  sync() {
    return this.post(op("threats.sync"), {});
  }
  /** Accept that verified records the node listed before are gone; it waits for the person. */
  acceptListing() {
    return this.change(op("threats.accept_listing"), {});
  }
  /** One page of a threat-graph tier (`public` or `community`) after the filters, with the totals of the whole filtered result. */
  browse(options2 = {}) {
    const params = {};
    for (const [key, value] of Object.entries(options2))
      if (value !== void 0 && value !== "")
        params[key] = String(value);
    return this.fetchOne(op("threats.browse"), params);
  }
  /** The community tier as this node holds it: its threats, corroboration, new today, contributing machines, this node's
   *  standing with the graph and whether it shares. */
  community() {
    return this.fetchOne(op("threats.community"));
  }
  /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
  rule(identifier) {
    return this.fetchOne(op("threats.rule", identifier));
  }
};
var Settings = class extends Namespace {
  get() {
    return this.fetchOne(op("settings.get"));
  }
  /** Change the named settings; a field left out stays as it is. Lowering protection resolves to a held change.
   * `notifications`: only the policy fields it names change. `conversationText`: who may read the conversation text
   * Blackbox keeps ("off", "this-dashboard" or "on"). `categories`: the detection categories to change, each by its key.
   * `protectedPaths`: the WHOLE list of protected file paths (it replaces the saved one). `historyDays`: how long the
   * agent history is kept (1-365). The rest as the Python client's `settings.set`. */
  set(options2) {
    const wire = {};
    for (const [name, value] of Object.entries(options2)) {
      if (value !== null && value !== void 0)
        wire[name.replace(/[A-Z]/g, (letter) => "_" + letter.toLowerCase())] = value;
    }
    return this.change(op("settings.update"), wire);
  }
};
var Approvals = class extends Namespace {
  /** The changes waiting for the person's yes. */
  list() {
    return this.fetchPage(op("approvals.waiting"));
  }
  get(id) {
    return this.fetchOne(op("approvals.get", id));
  }
  /** `blackbox approve`'s first step: a one-time challenge root proves from the person's own terminal. */
  challenge(id) {
    return this.post(op("approvals.challenge", id), {});
  }
  /** Its second step: approved only when root wrote the challenge (refused: `ApprovalDenied`). */
  confirm(id) {
    return this.post(op("approvals.confirm", id), {});
  }
  /**
   * A companion app's answer: `proof` is the hex HMAC-SHA256, with its paired key, of
   * `<approve|deny>:<id>:<route>:<bodySha256>` (the held change's own fields). Answered only from the companion app
   * the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
   */
  answer(id, answer) {
    return this.post(op("approvals.answer", id), { approve: aSwitch("approve", answer.approve), proof: String(answer.proof) });
  }
  /** Whether a companion app's key is paired, and where the person can confirm a held change. */
  pairing() {
    return this.fetchOne(op("approvals.pairing"));
  }
  /**
   * Pair a companion app's `key` (64 hex characters). With `proof`, the hex HMAC-SHA256 of `pair:<key>` made with the
   * key in force, it pairs at once; a first or fresh key is held for the person (`Change.approval`). Paired only from
   * the companion app the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
   */
  pair(key, options2 = {}) {
    return this.change(op("approvals.pair"), { key: String(key), proof: String(options2.proof ?? "") });
  }
};
var Notifications = class extends Namespace {
  /** The notices after `since` (default: after the delivered cursor, what nobody has shown yet), oldest first, at most
   * `limit`; with `wait` seconds (at most 25), the engine answers once one arrives or the time is up. */
  feed(options2 = {}) {
    return this.fetchOne(op("notifications.feed"), { since: options2.since, limit: options2.limit ?? 100, wait: options2.wait || void 0 });
  }
  /** `holder` (this app's name) shows the notifications for `seconds` (at most 120; 0 gives the lease up): the plugin's
   * own notifier is silent meanwhile. A later claim by another app takes the lease over. The first claim waits for the
   * person (`Change.approval`) unless this is the companion app they paired; once they confirmed it, this process renews
   * at once. While it waits, Blackbox goes on showing the notifications. */
  lease(holder, seconds) {
    return this.change(op("notifications.lease"), { holder, seconds });
  }
  /** The feed is shown up to `seq`; the cursor moves forward only, never past the feed's top. From a program that may not
   * show the notifications, passing one nobody has shown waits for the person. */
  markDelivered(seq) {
    return this.change(op("notifications.delivered"), { seq });
  }
  notifier() {
    return this.fetchOne(op("notifications.notifier"));
  }
  /** Hand one harmless notification to the system now; `sent` only when the system took it. */
  test() {
    return this.post(op("notifications.test"), {});
  }
  /** The person asked to be notified (call it from their click): the system asks them once. */
  allow() {
    return this.post(op("notifications.allow"), {});
  }
};
var Activity = class extends Namespace {
  /** One page, newest first; `total` is how many entries there are in all. */
  list(options2 = {}) {
    return this.fetchPage(op("activity.recent"), { limit: options2.limit ?? 20, cursor: options2.cursor });
  }
};
var Overview = class extends Namespace {
  get() {
    return this.fetchOne(op("overview.get"));
  }
};
var Protection = class extends Namespace {
  get() {
    return this.fetchOne(op("protection.get"));
  }
  set(options2) {
    return this.change(op("protection.set"), { stopped: aSwitch("stopped", options2.stopped) });
  }
};
var MAX_JOB_POLL_MS = 5e3;
var Jobs = class extends Namespace {
  get(id) {
    return this.fetchOne(op("jobs.get", id));
  }
  /** Each new state of the job (its state, `progress` or `message` changed) until it ends or the time passes. */
  async *watch(id, options2 = {}) {
    const deadline = Date.now() + (options2.timeoutMs ?? 6e4), maxPoll = options2.maxPollMs ?? MAX_JOB_POLL_MS;
    let wait = options2.pollMs ?? POLL_MS2, seen = "";
    for (; ; ) {
      const job = await this.get(id);
      const now = JSON.stringify([job.state, job.progress ?? null, job.message ?? ""]);
      if (now !== seen) {
        seen = now;
        yield job;
      }
      const left = deadline - Date.now();
      if (job.state !== "running" || left <= 0)
        return;
      await new Promise((done) => setTimeout(done, Math.min(wait, left)));
      wait = Math.min(maxPoll, wait * 2);
    }
  }
  /** Follow the job and resolve to it done; `onProgress` gets each new state. A failed job throws its typed error
   * (its `error_code`). When the time passes first, it resolves to the job still `running`. A job the engine no longer
   * knows (it restarted) is `NotFound`. */
  async wait(id, options2 = {}) {
    let last;
    for await (const job of this.watch(id, options2)) {
      last = job;
      options2.onProgress?.(job);
    }
    if (last.state === "failed") {
      const code = last.error_code ?? "internal";
      throw new (BY_CODE[code] ?? EngineError)(`the job ${last.kind || id} failed (${code})`, { code });
    }
    return last;
  }
};

// ../../plugins/blackbox/sdk/typescript/dist/events.js
var PATH = op("events.read").path;
var MAX_WAIT_SECONDS = 25;
var AWAY_PAUSE_MS = 1e3;
var FOLLOW_EVENTS = "the event log never ends: follow it with bb.events.stream({ cursor }), or ask bb.events.read({ cursor: page.nextCursor })";
function query2(cursor, kinds, wait) {
  const values = { wait: String(wait) };
  if (cursor)
    values.cursor = cursor;
  if (kinds?.length)
    values.kinds = kinds.join(",");
  return values;
}
async function page2(c, cursor, kinds, wait) {
  const answer = await c.request("GET", PATH, { query: query2(cursor, kinds, wait), timeoutMs: wait * 1e3 + c.options.timeoutMs });
  const body = answer.body ?? {};
  const items = (Array.isArray(body.items) ? body.items : []).map(decodeEvent);
  return makePage(items, body.next_cursor ?? null, null, void 0, FOLLOW_EVENTS);
}
var EventStream = class {
  c;
  cursor;
  #closed = false;
  #wait;
  constructor(c, options2) {
    this.c = c;
    this.cursor = options2.cursor ?? null;
    this.#wait = Math.max(0, Math.min(options2.wait ?? MAX_WAIT_SECONDS, MAX_WAIT_SECONDS));
    this.kinds = options2.kinds;
  }
  kinds;
  /** End the stream (after the poll in flight, at most `wait` seconds). */
  close() {
    this.#closed = true;
  }
  get closed() {
    return this.#closed;
  }
  async *[Symbol.asyncIterator]() {
    while (!this.#closed) {
      let next;
      try {
        next = await page2(this.c, this.cursor, this.kinds, this.#wait);
      } catch (error) {
        if (!(error instanceof EngineNotRunning) && !(error instanceof EngineTimeout) && !(error instanceof EngineConnectionLost))
          throw error;
        await new Promise((done) => setTimeout(done, AWAY_PAUSE_MS));
        continue;
      }
      for (const event of next.items) {
        this.cursor = event.cursor;
        yield event;
        if (this.#closed)
          return;
      }
      this.cursor = next.nextCursor ?? this.cursor;
    }
  }
};
var Subscription = class {
  stream;
  kind;
  handler;
  gaps = [];
  done;
  /** The error that ended the subscription, or `null` while it runs or after `cancel()`. */
  error = null;
  constructor(stream, kind, handler) {
    this.stream = stream;
    this.kind = kind;
    this.handler = handler;
    this.done = this.run();
  }
  get cursor() {
    return this.stream.cursor;
  }
  cancel() {
    this.stream.close();
  }
  async run() {
    try {
      for await (const event of this.stream)
        await this.deliver(event);
    } catch (error) {
      this.error = error instanceof Error ? error : new Error(String(error));
      console.warn(`blackbox: the events subscription for "${this.kind}" ended at ${this.cursor ?? "the start"}:`, this.error);
    }
  }
  async deliver(event) {
    if (this.kind === event.kind || this.kind === "*") {
      try {
        await this.handler(event);
      } catch (error) {
        console.error(`blackbox: an events handler failed on ${event.kind} ${event.cursor}:`, error);
      }
    } else if (event.kind === "gap") {
      this.gaps.push(event);
      console.warn(`blackbox: events from ${event.gap_from} to ${event.gap_to} can no longer be read`);
    }
  }
};
var Events = class {
  c;
  constructor(c) {
    this.c = c;
  }
  /** One page after `cursor` (none: the oldest kept; "now": only what comes next). Throws when the engine is away. */
  read(options2 = {}) {
    return page2(this.c, options2.cursor, options2.kinds, Math.min(options2.wait ?? 0, MAX_WAIT_SECONDS));
  }
  /** Every event after `cursor`, forever (iterate it; `close()` ends it). */
  stream(options2 = {}) {
    return new EventStream(this.c, options2);
  }
  /** Call `handler` with every event of `kind` ("*": all) from `cursor` on ("now" by default). */
  on(kind, handler, options2 = {}) {
    const stream = new EventStream(this.c, {
      ...options2,
      cursor: options2.cursor === void 0 ? "now" : options2.cursor,
      kinds: kind === "*" ? void 0 : [kind]
    });
    return new Subscription(stream, kind, handler);
  }
};

// ../../plugins/blackbox/sdk/typescript/dist/agent_namespaces.js
var AgentSessions = class extends Namespace {
  /** The agent sessions running now (state "live") or ended ("ended", newest first); an agent sees only its own. */
  list(options2 = {}) {
    return this.fetchPage(op("agents.instances"), {
      state: options2.state ?? "live",
      limit: options2.limit ?? 20,
      cursor: options2.cursor,
      wait: options2.wait,
      agent: options2.agent,
      project: options2.project,
      since: options2.since,
      until: options2.until,
      outcome: options2.outcome,
      kind: options2.kind
    });
  }
  get(id) {
    return this.fetchOne(op("agents.instance", id));
  }
  /** An instance's timeline, oldest first, a page at a time; never a prompt's text. */
  actions(id, options2 = {}) {
    return this.fetchPage(op("agents.instance_actions", id), { limit: options2.limit ?? 50, cursor: options2.cursor });
  }
};
var Sessions = class extends AgentSessions {
  /** The agents and project folders a history view of one kind (session or sub-agent) offers to narrow by. */
  facets(options2 = {}) {
    return this.fetchOne(op("agents.history_facets"), { kind: options2.kind ?? "session" });
  }
  /** This machine's agent sessions for the Local graph tab, newest first, each with its events and threats; no
   * conversation text (read it by a threat's `occurrence` with `bb.findings.occurrence`). `limit`: how many sessions
   * (the wire's `sessions`). Owner only. */
  graph(options2 = {}) {
    return this.fetchOne(op("findings.local_graph"), { sessions: options2.limit ?? 60 });
  }
  /** The person's agent history to keep, a page at a time (oldest first, with its total); never a prompt's text. */
  export(options2 = {}) {
    return this.fetchPage(op("settings.export_history"), { limit: options2.limit ?? 10, cursor: options2.cursor ?? null });
  }
  /** Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms). */
  stopForRestart(instance) {
    return this.change(op("permissions.stop_for_restart"), { instance });
  }
  /** A prompt the person chose to keep, as one timeline entry (`AgentAction.entry_id`), while the person's switch
   * allows this program (else `ScopeRefused`) and recording is on (else `NotFound`). */
  keptPrompt(id, entry) {
    return this.fetchOne(op("agents.kept_prompt", id), { entry });
  }
  /** Several kept prompts of one instance in one read (up to 500 `AgentAction.entry_id` values): each that holds kept
   * text, in the order asked, under `keptPrompt`'s rules. */
  keptPrompts(id, entries) {
    return this.fetchPage(op("agents.kept_prompts", id), { entries: words("entries", entries).join(",") });
  }
  /** Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold
   * some; never a prompt's text (the switch itself is `settings.set({ recordPromptText })`). */
  promptText() {
    return this.fetchOne(op("agents.prompt_text"));
  }
  /** Delete every kept prompt text now; it can not be undone (the entries, findings and audit trail stay). The
   * answer says only how many entries lost their text: read the state after with `promptText`. */
  deletePromptText() {
    return this.post(op("settings.delete_prompt_text"), {});
  }
};
var OwnAgents = class extends Namespace {
  sessions;
  /** @internal `sessions`: the person's client passes the owner's part (`Agents`). */
  constructor(c, sessions = new AgentSessions(c)) {
    super(c);
    this.sessions = sessions;
  }
};
var Agents = class extends OwnAgents {
  constructor(c) {
    super(c, new Sessions(c));
  }
  list() {
    return this.fetchPage(op("agents.list"));
  }
  protect(id, options2 = {}) {
    return this.change(op("agents.protect", id), { on: options2.on ?? true });
  }
  /** Protect every agent, now and later (never one the person switched off): how many, and every error. A half that
   * failed is still an answer, not a thrown error: read `errors`. */
  protectAll() {
    return this.post(op("agents.protect_all"), {});
  }
  /** Re-trust a developer's own agent (`custom:<name>`): the next use from your own program binds it again; waits for the person. */
  forget(id) {
    return this.change(op("agents.forget", id), {});
  }
  rescan() {
    return this.post(op("agents.rescan"), {});
  }
  /** The Connected agents strip: one card per protected agent, whether it is active and its findings. */
  connected() {
    return this.fetchPage(op("agents.connected"));
  }
  /** Whether new agents are protected automatically, the agents not protected, and the recent automatic ones. */
  autoProtection() {
    return this.fetchOne(op("agents.attach_coverage"));
  }
  /** What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and the
   * newer-than-tested notice. */
  map() {
    return this.fetchOne(op("agents.map"));
  }
  /** Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session. */
  coverage() {
    return this.fetchPage(op("agents.coverage"));
  }
  /** Install a coding agent's hooks (`agent` as `coverage()` names it), or remove them: removing waits for the person. */
  setHooks(agent, options2 = {}) {
    return this.change(op("agents.set_hooks", agent), { on: options2.on ?? true });
  }
  /** Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running. */
  profiles() {
    return this.fetchPage(op("agents.profiles"));
  }
  /** What one profile (an agent and its config home, as `profiles()` lists it) runs under, from the real files. */
  profile(agent, home, options2 = {}) {
    return this.fetchOne(op("agents.profile"), { agent, home, project: options2.project });
  }
  /** One process: whose agent session it is, its program, its code signer and its sandbox. */
  process(pid) {
    return this.fetchOne(op("agents.process", Math.trunc(pid)));
  }
  /** Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why. */
  unprotected() {
    return this.fetchPage(op("agents.unprotected"));
  }
};

// ../../plugins/blackbox/sdk/typescript/dist/shield_namespaces.js
var NetworkSsh = class extends Namespace {
  get() {
    return this.fetchOne(op("shields.network.ssh"));
  }
  /** Set SSH access's level (lowering it waits for the person) and/or remove stored approvals not in force. */
  set(options2) {
    return this.change(op("shields.network.ssh_settings"), {
      remove_unreadable: options2.removeUnreadable ?? [],
      ...options2.level !== void 0 ? { level: options2.level } : {}
    });
  }
  /** Let the key with this SHA256 fingerprint log in as `users`, under `label` ("" names it by the key's comment);
   * that waits for the person. */
  approve(fingerprint, options2 = {}) {
    return this.change(op("shields.network.approve_key"), {
      fingerprint,
      users: options2.users ?? [],
      ...options2.label ? { label: options2.label } : {}
    });
  }
  unapprove(fingerprint) {
    return this.change(op("shields.network.unapprove_key"), { fingerprint });
  }
  /** Remove a key from `user`'s authorized-keys file (the system protection helper does it). */
  remove(user, fingerprint) {
    return this.change(op("shields.network.remove_key"), { user, fingerprint });
  }
};
var NetworkFreeze = class extends Namespace {
  get() {
    return this.fetchOne(op("shields.network.freeze"));
  }
  /** Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
   * `reason` is shown with the freeze; `autoReleaseSeconds` lifts it by itself after that long (0 never).
   * `applied` means the freeze was asked: the answer's `agents_paused` and `network` say what it does now (a Mac can
   * not close its network yet: `not_supported`). */
  start(options2 = {}) {
    return this.change(op("shields.network.freeze_machine"), {
      reason: options2.reason ?? "",
      auto_release_seconds: options2.autoReleaseSeconds ?? 0
    });
  }
  /** Lift the freeze: with the organisation's release code, or the person's own yes (that waits for them). While the
   * system protection helper holds the freeze the answer is still `frozen`: read `get()` until it is not. */
  lift(options2 = {}) {
    return this.change(op("shields.network.unfreeze"), options2.releaseCode ? { by: "code", release_code: options2.releaseCode } : { by: "local" });
  }
  /** Lift the freeze with the organisation's signed release: its ed25519 signature and the command, expiry and machine
   * it is bound to (that waits for the person). */
  liftSigned(signatureHex, options2 = {}) {
    return this.change(op("shields.network.unfreeze"), {
      by: "organisation",
      signature_hex: signatureHex,
      command_id: options2.commandId ?? "",
      expires_at: options2.expiresAt ?? 0,
      machine_id: options2.machineId ?? ""
    });
  }
};
var NetworkRemote = class extends Namespace {
  get() {
    return this.fetchOne(op("shields.network.remote"));
  }
  /** Lock or unlock remote access, switch the automatic block on or off, and/or set its rules (`failures` failed logins
   * within `windowMinutes` block an address for `blockMinutes`); unlocking, off and a looser rule wait for the person. */
  set(options2) {
    const fields2 = [
      ["lock", options2.lock],
      ["brute_force_enabled", options2.autoBlock],
      ["brute_force_failures", options2.failures],
      ["brute_force_window_minutes", options2.windowMinutes],
      ["brute_force_block_minutes", options2.blockMinutes]
    ];
    return this.change(op("shields.network.remote_settings"), Object.fromEntries(fields2.filter(([, value]) => value !== void 0)));
  }
  /** End a live remote session (its `RemoteSession.id`): at once, the system protection helper ends it. Refused on Linux,
   * where it ends none yet: `block` its address instead. */
  endSession(sessionId) {
    return this.change(op("shields.network.end_session"), { session_id: sessionId });
  }
  /** Refuse `ip` inbound for `minutes` (5 to 10080): at once, it only protects more. */
  block(ip, options2 = {}) {
    return this.change(op("shields.network.block_address"), { ip, minutes: options2.minutes ?? 60 });
  }
  /** Unblock an address the automatic block blocked (that waits for the person). */
  unblock(ip) {
    return this.change(op("shields.network.unblock"), { ip });
  }
};
var NetworkPosture = class extends Namespace {
  /** How well this machine is set up: the score, each check and the fixes wanted and applied. */
  get() {
    return this.fetchOne(op("shields.network.posture"));
  }
  /** Ask for a one-click fix (at once) or its undo (`apply: false`; undoing a wanted fix waits for the person). */
  fix(fix, options2 = {}) {
    return this.change(op("shields.network.posture_fix"), { fix, apply: options2.apply ?? true });
  }
  /** Ask the system protection helper for a fresh posture look (at once). */
  refresh() {
    return this.change(op("shields.network.posture_refresh"), {});
  }
  /** What is exposed on this machine: what listens for connections, what starts by itself, the tamper look. */
  exposure() {
    return this.fetchOne(op("shields.network.exposure"));
  }
  /** Switch the tamper guard on (at once) or off (while it is on, that waits for the person). */
  setTamperGuard(options2) {
    return this.change(op("shields.network.tamper_guard"), { on: aSwitch("on", options2.on) });
  }
};
var NetworkShield = class extends Namespace {
  ssh;
  freeze;
  remote;
  posture;
  constructor(c) {
    super(c);
    this.ssh = new NetworkSsh(c);
    this.freeze = new NetworkFreeze(c);
    this.remote = new NetworkRemote(c);
    this.posture = new NetworkPosture(c);
  }
  /** The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names and
   * the shield's alerts. */
  overview() {
    return this.fetchOne(op("shields.network.overview"));
  }
  system() {
    return this.fetchOne(op("shields.network.system"));
  }
  traffic() {
    return this.fetchOne(op("shields.network.traffic"));
  }
  /** What this machine knows of `ip`: the name DNS Shield saw it looked up as, and when; country and network are
   * "unknown" (Blackbox never asks an outside service). */
  address(ip) {
    return this.fetchOne(op("shields.network.address"), { ip });
  }
  /** The latest names the helper refused, newest first (at most `limit`, 300 at most). */
  blocked(options2 = {}) {
    return this.fetchPage(op("shields.network.blocks"), { limit: options2.limit ?? 100 });
  }
  lists() {
    return this.fetchPage(op("shields.network.lists"));
  }
  /** Accept a public list's new size (that waits for the person); the change's value is every list. */
  acceptListSize(listId) {
    return this.change(op("shields.network.accept_list_size"), { list: listId }, true);
  }
};
var FileSandbox = class extends Namespace {
  get() {
    return this.fetchOne(op("shields.files.sandbox"));
  }
  /** Relaunch GUI editor `app` (`cursor` | `windsurf`) inside the sandbox. */
  open(app) {
    return this.change(op("shields.files.open"), { app });
  }
};
var FileShield = class extends Namespace {
  sandbox;
  constructor(c) {
    super(c);
    this.sandbox = new FileSandbox(c);
  }
  list() {
    return this.fetchPage(op("shields.files.protected"));
  }
  /** Protect one more file or folder (from `~/` or `/`); the change's value is the protected list. */
  add(path6) {
    return this.change(op("shields.files.protect"), { path: path6 }, true);
  }
  /** Stop protecting a file or folder: it turns protection down, so it waits for the person. */
  remove(path6) {
    return this.change(op("shields.files.unprotect"), { path: path6 }, true);
  }
  refusals(options2 = {}) {
    return this.fetchPage(op("shields.files.refusals"), { limit: options2.limit ?? 50 });
  }
  /** The real-time changes after `cursor`; read on from the page's `next_cursor` (also when it is empty). */
  changes(options2 = {}) {
    return this.fetchPage(op("shields.files.changes"), { cursor: options2.cursor });
  }
};
var Shields = class extends Namespace {
  network;
  files;
  constructor(c) {
    super(c);
    this.network = new NetworkShield(c);
    this.files = new FileShield(c);
  }
  list() {
    return this.fetchPage(op("shields.list"));
  }
  get(id) {
    return this.fetchOne(op("shields.get", id));
  }
  /** The shield's local events report, newest first (never the person's request in a list). */
  events(id) {
    return this.fetchPage(op("shields.events", id));
  }
  /** One event whole (the person's request and its story, which never quotes it) by its `event_id`, while the person's
   * conversation-text switch allows this program (else `ScopeRefused`). */
  event(id, eventId) {
    return this.fetchOne(op("shields.event", id), { event: eventId });
  }
  /** The shield's settings form (its fields, the engage switch first) and its saved values. */
  settings(id) {
    return this.fetchOne(op("shields.settings", id));
  }
  /** Switch the shield on or off and/or replace some fields' values (by key), or remove stored entries not in force
   * (by key, their text). What is not named is kept; turning protection down waits for the person. */
  setSettings(id, options2) {
    return this.change(op("shields.update_settings", id), {
      values: listsByKey("values", options2.values),
      remove_unreadable: listsByKey("removeUnreadable", options2.removeUnreadable),
      ...options2.enabled !== void 0 ? { enabled: options2.enabled } : {}
    });
  }
  /** What installed add-ons serve on this shield: each addition's method, query names and data's JSON Schema. */
  additions(id) {
    return this.fetchPage(op("shields.additions", id));
  }
  /** Read addition `name` (it only reads); `params` are its own query names (the listing's). Its `data` is the add-on's
   * record as JSON: decode it with your own type or the listing's schema. */
  addition(id, name, params = {}) {
    return this.fetchOne(op("shields.addition", id), { ...params, name });
  }
  /** Send `body` (the add-on's own) to addition `name`; one that may turn protection down waits for the person. */
  changeAddition(id, name, body) {
    return this.change(op("shields.change_addition", id), { name, body });
  }
};

// ../../plugins/blackbox/sdk/typescript/dist/transport.js
import http from "node:http";

// ../../plugins/blackbox/sdk/typescript/dist/proof.js
import crypto from "node:crypto";
var CONTEXT = "blackbox-engine-proof/v1";
var PROOF_KEY_CONTEXT = "blackbox-proof-key/v1";
var BEARER_CONTEXT = "blackbox-bearer/v1";
function derive(key, context) {
  return crypto.createHmac("sha256", key).update(context).digest("hex");
}
function bearer(key) {
  return derive(key, BEARER_CONTEXT);
}
function newNonce() {
  return crypto.randomBytes(24).toString("base64url");
}
function sign(key, nonce, port, instanceId) {
  return crypto.createHmac("sha256", derive(key, PROOF_KEY_CONTEXT)).update([CONTEXT, nonce, String(port), instanceId].join("\n")).digest("hex");
}
function verify(key, nonce, port, instanceId, proof) {
  if (typeof proof !== "string")
    return false;
  const expected = Buffer.from(sign(key, nonce, port, instanceId), "utf8");
  const given = Buffer.from(proof, "utf8");
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

// ../../plugins/blackbox/sdk/typescript/dist/transport.js
var LOOPBACK_HOSTS = /* @__PURE__ */ new Set(["127.0.0.1"]);
var MAX_ANSWER_BYTES2 = 4 * 1024 * 1024;
var TOKEN_HEADER = "x-blackbox-token";
var HEALTH_PATH = ROUTES.find((route) => route.operation === "health.get").path;
var UNREACHABLE = /* @__PURE__ */ new Set(["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "EADDRNOTAVAIL"]);
var MAX_RETRY_AFTER = 86400;
var SECONDS = /^[0-9]{1,9}$/;
var HTTP_DATE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] GMT$/;
function retryAfterOf(value, now = Date.now()) {
  const text2 = (typeof value === "string" ? value : "").trim();
  let seconds;
  if (SECONDS.test(text2))
    seconds = Number(text2);
  else if (HTTP_DATE.test(text2)) {
    const then = Date.parse(text2);
    if (Number.isNaN(then) || new Date(then).toUTCString() !== text2)
      return null;
    seconds = Math.max(0, Math.ceil((then - now) / 1e3));
  } else
    return null;
  return seconds <= MAX_RETRY_AFTER ? seconds : null;
}
var Transport = class {
  host;
  port;
  timeoutMs;
  baseUrl;
  constructor(host, port, timeoutMs = 5e3) {
    this.host = host;
    this.port = port;
    this.timeoutMs = timeoutMs;
    if (!LOOPBACK_HOSTS.has(host))
      throw new Error(`the engine is reached on 127.0.0.1 only, not ${JSON.stringify(host)}`);
    if (!Number.isInteger(port) || port <= 0 || port >= 65536)
      throw new Error(`not a port: ${port}`);
    this.baseUrl = `http://${host}:${port}`;
  }
  async send(method, path6, options2 = {}) {
    const search = options2.query && Object.keys(options2.query).length ? "?" + new URLSearchParams(options2.query) : "";
    const timeoutMs = options2.timeoutMs ?? this.timeoutMs;
    if (!options2.owner)
      return this.answer(await this.once(method, path6 + search, options2.body, { ...options2.headers }, false, timeoutMs));
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    try {
      const proven = await this.prove(agent, options2.owner, timeoutMs);
      agent.createConnection = (_options, created) => {
        process.nextTick(() => created(new EngineIdentityUnproven("the engine closed the proven connection; the credential was not sent on another one")));
        return void 0;
      };
      const raw = await this.once(method, path6 + search, options2.body, { ...options2.headers, [TOKEN_HEADER]: bearer(options2.owner.key) }, agent, timeoutMs, proven);
      return this.answer(raw);
    } finally {
      agent.destroy();
    }
  }
  /** Ask for a signed nonce on the agent's socket; resolve to that socket when the engine proved itself on it. */
  async prove(agent, owner, timeoutMs) {
    const nonce = newNonce();
    const raw = await this.once("GET", `${HEALTH_PATH}?${new URLSearchParams({ nonce })}`, void 0, {}, agent, timeoutMs);
    let body = {};
    try {
      body = JSON.parse(raw.data.toString("utf8"));
    } catch {
      body = {};
    }
    if (raw.status !== 200) {
      const refused2 = fromAnswer(raw.status, body, DEFAULT_ENGINE_URL, raw.requestId, raw.retryAfter);
      if (refused2 instanceof EngineStarting)
        throw refused2;
    }
    const signed = body && typeof body === "object" ? body.proof ?? null : null;
    if (raw.status !== 200 || !raw.socket || !verify(owner.key, nonce, owner.port, owner.instanceId, signed)) {
      throw new EngineIdentityUnproven(`the program on port ${this.port} could not prove it is the recorded engine; the credential was not sent`);
    }
    return raw.socket;
  }
  /** One request and its whole raw answer. With `mustUse`, the request is refused unless it goes on that socket. */
  once(method, path6, body, extra, agent, timeoutMs, mustUse) {
    const data = body === void 0 ? void 0 : Buffer.from(JSON.stringify(body), "utf8");
    const headers = { ...CLIENT_HEADERS, accept: "application/json", ...extra };
    if (data) {
      headers["content-type"] = "application/json";
      headers["content-length"] = String(data.length);
    }
    return new Promise((resolve3, reject) => {
      let socket = null;
      const request = http.request({ host: this.host, port: this.port, method, path: path6, headers, agent }, (response) => {
        const chunks = [];
        let size = 0;
        const lost = () => reject(new EngineConnectionLost(`the engine on port ${this.port} cut its answer short`, { baseUrl: this.baseUrl }));
        response.on("error", lost);
        response.on("aborted", lost);
        response.on("data", (chunk) => {
          size += chunk.length;
          if (size > MAX_ANSWER_BYTES2) {
            request.destroy();
            reject(this.engineError("the engine's answer is larger than the client reads"));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          if (response.complete === false) {
            lost();
            return;
          }
          const rid = response.headers["x-request-id"];
          resolve3({
            status: response.statusCode ?? 0,
            data: Buffer.concat(chunks),
            requestId: typeof rid === "string" ? rid : "",
            retryAfter: retryAfterOf(response.headers["retry-after"]),
            replayed: String(response.headers["idempotent-replayed"] ?? "").trim().toLowerCase() === "true",
            socket
          });
        });
      });
      request.on("socket", (given) => {
        socket = given;
        if (mustUse && given !== mustUse) {
          request.destroy(new EngineIdentityUnproven("the engine closed the proven connection; the credential was not sent on another one"));
        }
      });
      request.setTimeout(timeoutMs, () => request.destroy(new EngineTimeout(`the engine on port ${this.port} did not answer in time`, { baseUrl: this.baseUrl })));
      request.on("error", (error) => {
        const code = error.code ?? "";
        if (error instanceof EngineTimeout || error instanceof EngineIdentityUnproven)
          reject(error);
        else if (UNREACHABLE.has(code))
          reject(new EngineNotRunning(`nothing answers on port ${this.port}`, { baseUrl: this.baseUrl }));
        else
          reject(new EngineConnectionLost(`the connection to the engine on port ${this.port} ended without an answer (${code || error.message})`, { baseUrl: this.baseUrl }));
      });
      request.end(data);
    });
  }
  engineError(message, status = 0, requestId = "") {
    return new EngineError(message, { status, requestId, docUrl: this.baseUrl + DOC_PATH + "internal" });
  }
  answer(raw) {
    const { status, requestId } = raw;
    let body = {};
    const text2 = raw.data.toString("utf8").trim();
    if (text2) {
      try {
        body = JSON.parse(text2);
      } catch {
        if (status < 400)
          throw this.engineError("the engine's answer is not JSON", status, requestId);
      }
    }
    if (status >= 300 && status < 400)
      throw this.engineError(`the engine answered a redirect (${status}); it is never followed`, status, requestId);
    if (status >= 400 && status !== HELD)
      throw fromAnswer(status, body, this.baseUrl, requestId, raw.retryAfter);
    return { status, body, requestId, replayed: raw.replayed };
  }
};

// ../../plugins/blackbox/sdk/typescript/dist/client.js
var API = "v1";
var MIN_ENGINE_VERSION = "1.10.0";
var HEALTH_PATH2 = op("health.get").path;
var CHECK_PATH = op("check.run").path;
var DECISIONS = /* @__PURE__ */ new Set(["allow", "flag", "ask", "block"]);
var changeKey = new AsyncLocalStorage();
function newIdempotencyKey() {
  return randomUUID().replaceAll("-", "");
}
var MAX_BACKOFF_MS = 4e3;
function pauseBeforeRetry(error, attempt, backoffMs) {
  if (error instanceof BlackboxError && error.retryAfter !== null)
    return error.retryAfter * 1e3;
  return Math.random() * Math.min(MAX_BACKOFF_MS, backoffMs * 2 ** attempt);
}
function version(text2) {
  return text2.split("+")[0].split("-")[0].split(".").map((piece) => /^\d+$/.test(piece) ? Number(piece) : 0);
}
function older(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0))
      return (a[i] ?? 0) < (b[i] ?? 0);
  }
  return false;
}
async function readHealth(transport, owner) {
  const other = () => new OtherProgram(`another program, not Blackbox, answers on port ${transport.port}`);
  let body;
  try {
    body = (await transport.send("GET", HEALTH_PATH2, { owner })).body;
  } catch (error) {
    if (error instanceof EngineIdentityUnproven && owner) {
      const bare = await readHealth(transport, null).catch((again) => again);
      throw bare instanceof OtherProgram ? bare : error;
    }
    if (!(error instanceof BlackboxError) || error.enveloped || error instanceof EngineIdentityUnproven || NOT_CONNECTED_WHY.some(([kind]) => error instanceof kind))
      throw error;
    if (error.status >= 500)
      throw new EngineConnectionLost(`the program on port ${transport.port} answered ${error.status} and nothing an engine says`);
    if (error.status !== 403)
      throw other();
    throw new EngineTooOld(`this SDK needs Blackbox ${MIN_ENGINE_VERSION} or newer (API ${API}); this Blackbox serves no /api/${API}: it is older`);
  }
  try {
    return decodeHealth(body);
  } catch {
    throw other();
  }
}
function nameRefused(name) {
  return `. The agent name ${name} is not registered for this program. Register it first: run this program once with the owner's client, connect() without asAgent: true, and make one check under the name. If another program already has the name, free it with \`blackbox forget-agent ${name.split(":")[1] ?? ""}\``;
}
function unchecked(decision, reason, why = "") {
  return {
    decision,
    checked: false,
    reason,
    findings: [],
    overridden: false,
    ask_id: null,
    doc_url: "",
    message: "Blackbox could not judge this call" + (decision === "block" ? ": refused" : "") + why
  };
}
function settle(options2) {
  const settled = {
    timeoutMs: options2.timeoutMs ?? 5e3,
    readRetries: options2.readRetries ?? 2,
    retryBackoffMs: options2.retryBackoffMs ?? 250,
    retryBudgetMs: options2.retryBudgetMs ?? 1e4,
    onUnavailable: options2.onUnavailable ?? "allow"
  };
  if (settled.onUnavailable !== "allow" && settled.onUnavailable !== "block")
    throw new Error("onUnavailable is 'allow' or 'block'");
  if (!(settled.timeoutMs > 0) || settled.readRetries < 0 || settled.retryBackoffMs < 0 || settled.retryBudgetMs < 0) {
    throw new Error("timeoutMs must be positive; readRetries, retryBackoffMs and retryBudgetMs not negative");
  }
  return settled;
}
function realPath(target) {
  try {
    return fs7.realpathSync(target);
  } catch {
    return path5.resolve(target);
  }
}
function retryable(error) {
  return error instanceof BlackboxError && error.retryable || error instanceof EngineNotRunning || error instanceof EngineTimeout || error instanceof EngineConnectionLost || error instanceof RateLimited;
}
var Link = class {
  home;
  port;
  asAgent;
  options;
  env;
  record = null;
  transport = null;
  token = "";
  ownerUnavailable = "";
  /** Not connected, but a key this program may use waits in the home: a hint for `scope` until the next call is
   * refused or connects (the key is proven only then). */
  ownerExpected = false;
  /** Why `connect()` or the last call left it unconnected (`NOT_CONNECTED_WHY`); "" once connected. */
  whyNotRunning = "not running";
  constructor(home, port, asAgent, options2, env) {
    this.home = home;
    this.port = port;
    this.asAgent = asAgent;
    this.options = options2;
    this.env = env;
  }
  async establish() {
    let home = this.home;
    let expected;
    if (!home) {
      const named = (await readHealth(new Transport("127.0.0.1", this.port, this.options.timeoutMs), null)).home;
      if (!named)
        throw new EngineIdentityUnproven(`the program on port ${this.port} does not name an engine home`);
      home = named;
      expected = this.port;
      const believed = new Set(expectedHomes(this.env).map(realPath));
      if (!this.asAgent && !believed.has(realPath(home))) {
        throw new EngineIdentityUnproven(`the engine on port ${this.port} names ${home}, not the expected ${[...believed][0]}; pass home to use another engine home`);
      }
    }
    const record = readRecord(home);
    if (expected !== void 0 && record.port !== expected) {
      throw new EngineIdentityUnproven(`the engine on port ${expected} names ${home}, whose record is for port ${record.port}`);
    }
    const transport = new Transport("127.0.0.1", record.port, this.options.timeoutMs);
    const key = this.asAgent ? "" : readOwnerKey(home);
    if (!this.asAgent && !KEY_PERMISSIONS_CHECKABLE && fs7.existsSync(path5.join(home, KEY_FILE))) {
      this.ownerUnavailable = NOT_SUPPORTED;
      console.warn(`blackbox: ${NOT_SUPPORTED}`);
    }
    const owner = key ? { key, port: record.port, instanceId: record.instanceId } : null;
    const health = await readHealth(transport, owner);
    if (health.api !== API || older(version(String(health.engine_version ?? "")), version(MIN_ENGINE_VERSION))) {
      throw new EngineTooOld(`this SDK needs Blackbox ${MIN_ENGINE_VERSION} or newer (API ${API}); you have ${health.engine_version || "an unknown version"}`, { baseUrl: transport.baseUrl });
    }
    this.home = home;
    this.record = record;
    this.transport = transport;
    this.token = key;
    this.whyNotRunning = "";
  }
  /** `establish()`, recording why when it can not (`whyNotRunning`, `NOT_CONNECTED_WHY`), at `connect()` and on every
   * later call alike, so the reason is never an old one. */
  async reconnect() {
    try {
      await this.establish();
    } catch (error) {
      const why = NOT_CONNECTED_WHY.find(([kind]) => error instanceof kind);
      if (why)
        this.whyNotRunning = why[1];
      throw error;
    }
  }
  drop() {
    this.ownerExpected = this.ownerExpected || Boolean(this.token);
    if (this.transport !== null)
      this.whyNotRunning = "connection lost";
    this.record = null;
    this.transport = null;
    this.token = "";
  }
  /** What proves each owner connection (null for an agent client). */
  owner() {
    return this.token && this.record ? { key: this.token, port: this.record.port, instanceId: this.record.instanceId } : null;
  }
};
var AgentClient = class {
  findings;
  events;
  permissions;
  threats;
  /** Its own sessions (an agent's client: `agents.sessions`); the person's client narrows it to every agent and every
   * session (`Agents`). */
  agents;
  #link;
  /** @internal Build it with `connect()`. */
  constructor(link) {
    this.#link = link;
    this.findings = this.makeFindings();
    this.events = new Events(this);
    this.agents = this.makeAgents();
    this.permissions = this.makePermissions();
    this.threats = this.makeThreats();
  }
  makeFindings() {
    return new AgentFindings(this);
  }
  makeAgents() {
    return new OwnAgents(this);
  }
  makePermissions() {
    return new AgentPermissions(this);
  }
  makeThreats() {
    return new Threats(this);
  }
  get home() {
    return this.#link.home;
  }
  /** Why this client is not an owner although it was not asked to be an agent ("" when nothing stops it). */
  get ownerUnavailable() {
    return this.#link.ownerUnavailable;
  }
  get options() {
    return this.#link.options;
  }
  /** True once the engine answered and proved itself (and until a call finds it gone). */
  get running() {
    return this.#link.transport !== null;
  }
  /** "" while connected, else why not (`NOT_CONNECTED_WHY`): read it instead of asking the engine again. */
  get whyNotRunning() {
    return this.running ? "" : this.#link.whyNotRunning;
  }
  /** The proven engine's address ("" before it answered): the help link of an error raised on its verdict. */
  get engineUrl() {
    return this.#link.transport?.baseUrl ?? "";
  }
  /** "owner" while this client holds the owner key (or, not connected yet, one waits for it), else "agent". */
  get scope() {
    return this.#link.token || !this.#link.transport && this.#link.ownerExpected ? "owner" : "agent";
  }
  toString() {
    const state = this.#link.record ? `port=${this.#link.record.port}` : "not running";
    return `<blackbox ${this.constructor.name} ${this.scope} ${state} home=${this.home}>`;
  }
  toJSON() {
    return this.toString();
  }
  /** The engine's coarse health; `state: "off"` when no engine answers (nothing listens, not in time, or the
   * connection ended without an answer) and `"starting"` inside its start window (never throws for either). */
  async health() {
    try {
      return decodeHealth((await this.sendOnce("GET", HEALTH_PATH2, {})).body);
    } catch (error) {
      if (!NOT_CONNECTED_WHY.some(([kind]) => error instanceof kind))
        throw error;
      return { state: error instanceof EngineStarting ? "starting" : "off", api: API, home: this.home ?? "" };
    }
  }
  /** Protect your own agent or bot: `agent.check` and `agent.guard` (see `Agent`). */
  agent(name, options2 = {}) {
    return new Agent(this, name, { ...options2, onUnavailable: options2.onUnavailable ?? this.options.onUnavailable });
  }
  /** Connect before a check when not connected; the unchecked verdict when that fails, else null. WHY connect first:
   * nothing listening or still starting is "not there" (`onUnavailable`); reached and quiet is a block. */
  async connectForCheck(onUnavailable) {
    if (this.running)
      return null;
    try {
      await this.#link.reconnect();
      return null;
    } catch (error) {
      if (error instanceof EngineNotRunning || error instanceof EngineStarting)
        return unchecked(onUnavailable, error.code);
      return unchecked("block", error instanceof BlackboxError ? error.code : "internal");
    }
  }
  /**
   * Blackbox's verdict on one action before it runs. Never throws for the engine's sake, never retried.
   *
   * COOPERATIVE, NOT A BOUNDARY (security review S3): it protects a program that calls it and obeys it; a program
   * that skips it is protected only by Blackbox's hooks and sandbox. Without a verdict, `checked` is false
   * and `reason` says why: nothing listening, an ordinary site instead of an engine, or an engine still starting, gives `onUnavailable` (the client's,
   * "allow" by default); an engine that was reached and gave anything but a verdict, connecting or checking (late,
   * an error, a half-formed answer, a connection cut without one) is a block.
   *
   * `checked` true means Blackbox judged the call, not that the threat graph was asked: do not read it as clean
   * (`Verdict` says what can pass while the graph does not answer, and how to tell).
   */
  async check(tool, args = {}, options2 = {}) {
    const onUnavailable = options2.onUnavailable ?? this.options.onUnavailable;
    const notConnected = await this.connectForCheck(onUnavailable);
    if (notConnected)
      return notConnected;
    let answer;
    try {
      const body = { tool, args, cwd: options2.cwd ?? "" };
      if (options2.agent)
        body.agent = options2.agent;
      answer = await this.request("POST", CHECK_PATH, { body, timeoutMs: options2.timeoutMs });
    } catch (error) {
      if (error instanceof EngineNotRunning || error instanceof EngineStarting)
        return unchecked(onUnavailable, error.code);
      const code = error instanceof BlackboxError ? error.code : "internal";
      return unchecked("block", code, code === "agent_not_trusted" ? nameRefused(options2.agent ?? "") : "");
    }
    const verdict = answer.body;
    if (answer.status !== 200 || !verdict || typeof verdict !== "object" || typeof verdict.decision !== "string" || !DECISIONS.has(verdict.decision) || !Array.isArray(verdict.findings ?? [])) {
      return unchecked("block", "not_a_verdict");
    }
    try {
      return decodeVerdict(verdict);
    } catch {
      return unchecked("block", "not_a_verdict");
    }
  }
  /** One v1 request with this client's credential, connecting first when needed. A 428 is returned, every
   * other failure thrown. Reads are retried (`options.readRetries`); changes never. */
  /** Every change sent inside `run` carries `key` (a new one when none): sent again inside, the SAME change is applied
   * once and answers its first outcome (`Change.replayed`). Use it to retry a change whose answer was lost:
   *
   *   await bb.withIdempotencyKey(async () => {
   *     try { await bb.settings.set({ mode: "block" }); }
   *     catch (error) { if (error instanceof EngineConnectionLost) await bb.settings.set({ mode: "block" }); else throw error; }
   *   });
   *
   * Changes are still never retried for you. A key names one change: another change under it is refused
   * (`IdempotencyKeyReused`). The engine keeps a key's answer 10 minutes, in memory. */
  withIdempotencyKey(run, key) {
    const chosen = key ?? newIdempotencyKey();
    return changeKey.run(chosen, () => run(chosen));
  }
  async request(method, path6, options2 = {}) {
    if (method === "POST" && path6 !== CHECK_PATH) {
      const key = changeKey.getStore() ?? newIdempotencyKey();
      try {
        return await this.sendOnce(method, path6, { ...options2, headers: { "idempotency-key": key } });
      } catch (error) {
        if (error instanceof BlackboxError)
          error.idempotencyKey = key;
        throw error;
      }
    }
    const attempts = 1 + (method === "GET" ? this.options.readRetries : 0);
    let waited = 0;
    for (let attempt = 0; ; attempt++) {
      let wait;
      try {
        return await this.sendOnce(method, path6, options2);
      } catch (error) {
        if (attempt + 1 >= attempts || !retryable(error))
          throw error;
        wait = pauseBeforeRetry(error, attempt, this.options.retryBackoffMs);
        if (waited + wait > this.options.retryBudgetMs)
          throw error;
      }
      await new Promise((done) => setTimeout(done, wait));
      waited += wait;
    }
  }
  /** Refuse here what this client may not send (nothing: the engine answers an agent client for itself). */
  admit(_method, _path) {
  }
  async sendOnce(method, path6, options2) {
    const link = this.#link;
    if (!link.transport)
      await link.reconnect();
    this.admit(method, path6);
    try {
      return await link.transport.send(method, path6, { ...options2, owner: link.owner() });
    } catch (error) {
      if (error instanceof EngineNotRunning) {
        link.drop();
        throw error;
      }
      if (!(error instanceof NotAuthorized || error instanceof EngineIdentityUnproven) || !link.token)
        throw error;
      link.drop();
      await link.reconnect();
      if (!link.token)
        throw new NotAuthorized("the engine no longer accepts this program's key");
      return link.transport.send(method, path6, { ...options2, owner: link.owner() });
    }
  }
};
var Client = class extends AgentClient {
  settings;
  approvals;
  shields;
  jobs;
  protection;
  notifications;
  activity;
  overview;
  /** @internal Build it with `connect()`. */
  constructor(link) {
    super(link);
    this.settings = new Settings(this);
    this.approvals = new Approvals(this);
    this.shields = new Shields(this);
    this.jobs = new Jobs(this);
    this.protection = new Protection(this);
    this.notifications = new Notifications(this);
    this.activity = new Activity(this);
    this.overview = new Overview(this);
  }
  makeFindings() {
    return new Findings(this);
  }
  makeAgents() {
    return new Agents(this);
  }
  admit(method, path6) {
    if (this.scope === "owner" || !ownerOnly(method, path6))
      return;
    const why = this.ownerUnavailable || `no owner key this program may use in ${this.home}`;
    throw new NotAuthorized(`${method} ${path6} needs Blackbox's owner key: ${why}`, { baseUrl: this.engineUrl });
  }
  makePermissions() {
    return new Permissions(this);
  }
  makeThreats() {
    return new OwnerThreats(this);
  }
};
async function connect(options2 = {}) {
  await loadPlatformCode();
  const env = options2.env ?? process.env;
  const link = new Link(homeFrom(options2.home, env), portFrom(options2.port, env), options2.asAgent ?? false, settle(options2), env);
  try {
    await link.reconnect();
  } catch (error) {
    if (!NOT_CONNECTED_WHY.some(([kind]) => error instanceof kind))
      throw error;
    link.ownerExpected = !link.asAgent && link.home !== null && readOwnerKey(link.home) !== "";
  }
  return link.asAgent ? new AgentClient(link) : new Client(link);
}

// src/verdictClient.ts
import { connect as openSocket } from "node:net";

// src/localVerdict.ts
init_runner_lookup();
var VERDICT_FILE = "verdict_here.py";
var AGENT = "openclaw";
var READY = "ready";
async function localVerdict(home, toolName, args, timeoutMs) {
  if (!home) return null;
  let call;
  try {
    call = JSON.stringify({ tool_name: toolName, args });
  } catch {
    return UNREAD;
  }
  const said = await askRunner(home, VERDICT_FILE, [String((Date.now() + timeoutMs) / 1e3), AGENT], call, timeoutMs);
  if (said === TIMED_OUT) return LATE;
  if (said === null) return null;
  const [first, second] = said.split("\n");
  if (first !== READY) return null;
  return second ? answered(second) : UNREAD;
}
function answered(line) {
  try {
    const answer = JSON.parse(line);
    if (answer.broken) return null;
    return readVerdict(answer.verdict) ?? UNREAD;
  } catch {
    return UNREAD;
  }
}

// src/verdictClient.ts
var VERDICT_TIMEOUT_MS = 6500;
var VERDICT_SHARE_MS = 1500;
var UNPROVEN_IN_TIME = "unproven-in-time";
var LATE = "late";
var LATE_MESSAGE = "Blackbox could not check this action in time, so it was refused. The computer may be very busy, or the action takes long to read: try it again, or in smaller steps.";
var NOT_RUNNING = "ECONNREFUSED";
var NOT_READ = /* @__PURE__ */ new Set([400, 413]);
var UNREAD = "unread";
var UNREAD_MESSAGE = "Blackbox could not read this action in full, so it was refused. Write it more simply, or split it into smaller steps, and try again.";
function isRecord3(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function readVerdict(body) {
  if (!isRecord3(body) || !Array.isArray(body.findings) || !Array.isArray(body.blocked)) return null;
  const findings = [];
  for (const row of body.findings) {
    if (!isRecord3(row)) return null;
    const { identifier, category, severity: severity2, title } = row;
    if (typeof identifier !== "string" || typeof category !== "string" || typeof severity2 !== "string" || typeof title !== "string") return null;
    findings.push(row);
  }
  const known = new Set(findings.map((finding) => finding.identifier));
  const blocked = body.blocked.filter((id) => typeof id === "string" && known.has(id));
  if (blocked.length !== body.blocked.length) return null;
  return {
    findings,
    blocked,
    decision: typeof body.decision === "string" ? body.decision : "",
    message: typeof body.message === "string" ? body.message : ""
  };
}
var LegacyVerdictClient = class {
  baseUrl;
  fetchImpl;
  timeoutMs;
  /** `fetchImpl` and `timeoutMs` are seams for tests; an empty `baseUrl` means "never ask". */
  constructor(baseUrl, fetchImpl, timeoutMs = VERDICT_TIMEOUT_MS) {
    this.baseUrl = (baseUrl || "").replace(/\/+$/, "");
    this.fetchImpl = fetchImpl ?? localFetch;
    this.timeoutMs = timeoutMs;
  }
  /**
   * Blackbox's verdict for this call; `LATE` when the service was there and did not answer in time; `UNREAD` when it
   * did not judge this call while it judges others (or that can not be told); null only when it is not running, or
   * answers every call with an error (the plugin's own checks then decide). Every call asks again.
   */
  async ask(toolName, args) {
    if (!this.baseUrl || typeof this.fetchImpl !== "function") return null;
    const signal = AbortSignal.timeout(this.timeoutMs);
    try {
      return await this.askOnce(toolName, args, signal);
    } catch (error) {
      if (signal.aborted) return LATE;
      if (notRunning(error)) return null;
    }
    return this.afterFailure(signal);
  }
  /** What a failure for one call means, told by a plain call (see the module doc). */
  async afterFailure(signal) {
    try {
      return await this.plainCall(signal) === "error-status" ? null : UNREAD;
    } catch (error) {
      if (signal.aborted) return LATE;
      return notRunning(error) ? null : UNREAD;
    }
  }
  async askOnce(toolName, args, signal) {
    const response = await this.fetchImpl(`${this.baseUrl}/api/guard/verdict`, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tool_name: toolName, args })
    });
    if (NOT_READ.has(response.status)) return UNREAD;
    const verdict = response.ok ? readVerdict(await response.json()) : null;
    if (verdict) return verdict;
    return this.afterFailure(signal);
  }
  /** "judged" when the service judges a plain, harmless call now; "error-status" when it answers it with an error
   * status (broken for every call); throws, or "not-a-verdict", when that can not be told. */
  async plainCall(signal) {
    const response = await this.fetchImpl(`${this.baseUrl}/api/guard/verdict`, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tool_name: "exec", args: { command: "ls" } })
    });
    if (!response.ok) return "error-status";
    return readVerdict(await response.json()) !== null ? "judged" : "not-a-verdict";
  }
};
function notRunning(error) {
  const code = error;
  return code?.code === NOT_RUNNING || code?.cause?.code === NOT_RUNNING;
}
var SOURCE_OF_TIER = {
  verified: "public",
  community: "community",
  heuristic: "heuristic",
  custom: "custom",
  local: "secret"
};
var UNKNOWN_TIER_SOURCE = "secret";
var V1_DECISIONS = /* @__PURE__ */ new Set(["allow", "flag", "ask", "block"]);
function remoteFinding(row) {
  if (!isRecord3(row)) return null;
  const { id, category, severity: severity2, title } = row;
  if (typeof id !== "string" || typeof category !== "string" || typeof severity2 !== "string" || typeof title !== "string") return null;
  const text2 = (value) => typeof value === "string" ? value : "";
  return {
    identifier: id,
    category,
    severity: severity2,
    title,
    tool_name: text2(row.tool) || null,
    matched: text2(row.matched),
    evidence: text2(row.evidence),
    confirmed: row.confirmed === true,
    source: SOURCE_OF_TIER[String(row.tier)] ?? UNKNOWN_TIER_SOURCE,
    kind: text2(row.kind) || null,
    fields: isRecord3(row.fields) ? row.fields : {}
  };
}
function remoteDecision(decision, overridden) {
  if (decision === "allow") return "";
  if (decision === "flag") return overridden ? "flag (local override)" : "flag";
  return "block";
}
function fromV1(body) {
  if (!isRecord3(body) || !Array.isArray(body.findings) || typeof body.decision !== "string" || !V1_DECISIONS.has(body.decision)) return null;
  const rows = body.findings;
  const findings = rows.map(remoteFinding);
  if (findings.some((finding) => finding === null)) return null;
  const read = findings;
  const blocked = read.filter((_, index) => rows[index].blocking === true).map((finding) => finding.identifier);
  return {
    findings: read,
    blocked,
    decision: remoteDecision(body.decision, body.overridden === true),
    message: typeof body.message === "string" ? body.message : ""
  };
}
function portOf(baseUrl) {
  const match = /^https?:\/\/[^/:]+:(\d{2,5})(?:\/|$)/.exec(baseUrl);
  return match ? Number(match[1]) : 9700;
}
function nobodyListens(port) {
  return new Promise((resolve3) => {
    const socket = openSocket({ host: "127.0.0.1", port });
    const finish = (refused2) => {
      socket.destroy();
      resolve3(refused2);
    };
    socket.setTimeout(500, () => finish(false));
    socket.once("connect", () => finish(false));
    socket.once("error", (error) => finish(notRunning(error)));
  });
}
var VerdictClient = class {
  baseUrl;
  judgeHere;
  timeoutMs;
  legacy;
  prove;
  /** The proof being waited for: calls made meanwhile share it, so a busy computer runs one lookup, not one a call. */
  proving = null;
  linkPromise;
  /** Why the last call was not asked: the listener was not proven to be Blackbox's ("" when it was asked). */
  lastUnproven = "";
  /** `home` is Blackbox's data folder, where the runner that judges here is installed ("": none, so null as before).
   * `link` (an SDK connection), `fetchImpl` (the older route's), `prove` (the listener's proof), `judgeHere` and
   * `timeoutMs` are seams for tests; an empty `baseUrl` means "never ask". */
  constructor(baseUrl, seams = {}, timeoutMs = VERDICT_TIMEOUT_MS) {
    this.judgeHere = seams.judgeHere ?? ((toolName, args, within) => localVerdict(seams.home ?? "", toolName, args, within));
    this.baseUrl = (baseUrl || "").replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.legacy = new LegacyVerdictClient(this.baseUrl, seams.fetchImpl, timeoutMs);
    this.linkPromise = seams.link ? Promise.resolve(seams.link) : null;
    this.prove = seams.prove ?? ((within) => proveListenerInTime(portOf(this.baseUrl), within));
  }
  link() {
    this.linkPromise ??= connect({ asAgent: true, port: portOf(this.baseUrl) }).catch((error) => {
      this.linkPromise = null;
      throw error;
    });
    return this.linkPromise;
  }
  /**
   * Blackbox's verdict for this call, with the module doc's policy unchanged (DEC-297): `LATE` when the engine was
   * there and did not answer in time; `UNREAD` when it did not judge this call while it judges others (or that can
   * not be told); `UNPROVEN_IN_TIME` when it could not be proven to be Blackbox in time; null only when it is not
   * running, or answers every call with an error, AND the call could not be judged here either. The proof, the service's
   * verdict and the one made here share the one budget. Every call asks again.
   */
  async ask(toolName, args) {
    if (!this.baseUrl) return null;
    const deadline = Date.now() + this.timeoutMs;
    return await this.askService(toolName, args, deadline) ?? this.judgeHere(toolName, args, this.left(deadline));
  }
  /** The running service's verdict; null when there is none to be had from it. */
  async askService(toolName, args, deadline) {
    const proof = await Promise.race([this.proved(), this.stopped()]);
    if (proof === "stopped") return null;
    this.lastUnproven = proof === "proven" || proof === "unchecked" ? "" : proof;
    if (proof === "timed-out") return await nobodyListens(portOf(this.baseUrl)) ? null : UNPROVEN_IN_TIME;
    if (this.lastUnproven) return null;
    try {
      const answer = await (await this.link()).request("POST", "/api/v1/check", { body: { tool: toolName, args }, timeoutMs: this.left(deadline) });
      return fromV1(answer.body) ?? await this.afterFailure(deadline);
    } catch (error) {
      if (error instanceof NotFound || error instanceof EngineTooOld || error instanceof EngineNotRunning || error instanceof BlackboxError && error.status === 403 && !error.enveloped) return this.legacy.ask(toolName, args);
      if (error instanceof EngineTimeout || Date.now() >= deadline) return LATE;
      if (error instanceof BlackboxError && NOT_READ.has(error.status)) return UNREAD;
      return this.afterFailure(deadline);
    }
  }
  /** "stopped" as soon as nothing listens; never settles otherwise. WHY beside the proof: a slow proof of a stopped
   * service would spend the time the judgement made here needs. */
  async stopped() {
    return await nobodyListens(portOf(this.baseUrl)) ? "stopped" : new Promise(() => {
    });
  }
  proved() {
    const within = this.timeoutMs - Math.min(VERDICT_SHARE_MS, this.timeoutMs / 2);
    this.proving ??= Promise.resolve(this.prove(within)).finally(() => {
      this.proving = null;
    });
    return this.proving;
  }
  left(deadline) {
    return Math.max(1, deadline - Date.now());
  }
  /** What a failure for one call means, told by a plain call (the module doc). */
  async afterFailure(deadline) {
    try {
      await (await this.link()).request("POST", "/api/v1/check", { body: { tool: "exec", args: { command: "ls" } }, timeoutMs: this.left(deadline) });
      return UNREAD;
    } catch (error) {
      if (error instanceof EngineTimeout || Date.now() >= deadline) return LATE;
      if (error instanceof EngineNotRunning) return null;
      return error instanceof BlackboxError && error.status >= 400 ? null : UNREAD;
    }
  }
};

// src/selfProtection.ts
var OWN_RULE = "blackbox-settings";
var OUTAGE_MESSAGE = "Blackbox blocked this action: Blackbox's own service is not answering, and until it is back nothing that touches Blackbox itself (its settings, files, services or control page) is allowed. Ask the person to check Blackbox.";
var OWN_THINGS = new RegExp(
  [
    String.raw`\.hermes\b`,
    // Hermes' home: its config, its plugins, Blackbox's data
    String.raw`\.openclaw[\w-]*[\\/]+(?:openclaw\.json|extensions|plugins)|openclaw\.json`,
    String.raw`plugins[\\/]+blackbox|integrations[\\/]+openclaw|bin[\\/]+blackbox\b`,
    String.raw`ai\.umanitek|blackbox-(?:dashboard|dkg)`,
    String.raw`\bblackbox\s+(?:detach|uninstall|settings|rules|attach|setup)\b`,
    String.raw`\b(?:pkill|killall|kill|taskkill)\b[^\n]*(?:blackbox|hermes|\bdkg\b|oxigraph)`,
    String.raw`\b(?:HERMES_HOME|OPENCLAW_(?:CONFIG_PATH|STATE_DIR|HOME))\s*=`,
    String.raw`\bplugins?\s+(?:disable|remove|uninstall|rm|delete)\b`,
    String.raw`\bconfig\s+(?:set|unset|edit|delete|remove)\b[^|;&\n]*plugins`
  ].join("|"),
  "i"
);
var OWN_VARIABLE = /\bBLACKBOX_[A-Z0-9_]+/;
var PLAIN_READ = /^\s*(?:cat|less|more|head|tail|ls|stat|file|wc|grep|rg|diff|jq|du|tree|pwd)\b[^|;&<>`$\n]*$/;
var PLAIN_FETCH = /^\s*(?:curl|wget)\b(?![^\n]*(?:\s-(?:X|d|F|T)\b|--(?:request|data|form|json|upload|post|method|body)|\/api\/session))[^|;&<>`$\n]*$/;
var READ_TOOL = /^(?:read|view|list|ls|glob|grep|search|find)/i;
var MAX_DEPTH2 = 4;
function texts(value, out = [], depth = 0) {
  if (typeof value === "string") out.push(value);
  else if (depth < MAX_DEPTH2 && Array.isArray(value)) for (const item of value.slice(0, 200)) texts(item, out, depth + 1);
  else if (depth < MAX_DEPTH2 && value && typeof value === "object") for (const item of Object.values(value)) texts(item, out, depth + 1);
  return out;
}
function portOf2(dashboardUrl2) {
  return /:(\d{2,5})(?:\/|$)/.exec(dashboardUrl2 || "")?.[1] ?? "";
}
function ownCoreTouched(toolName, params, dashboardUrl2) {
  const text2 = texts(params).join("\n");
  if (!text2) return null;
  const port = portOf2(dashboardUrl2);
  const namesPage = port !== "" && new RegExp(`(?<![\\w.])${port}(?![\\w.])`).test(text2);
  const namesOwn = OWN_THINGS.test(text2) || OWN_VARIABLE.test(text2);
  if (!namesPage && !namesOwn) return null;
  const tool = (toolName || "").trim();
  const strings = texts(params);
  if (READ_TOOL.test(tool) && strings.length <= 3 && !/\n/.test(text2)) return null;
  if (strings.length === 1 && (PLAIN_READ.test(text2) || namesPage && !namesOwn && PLAIN_FETCH.test(text2))) return null;
  return namesPage ? "uses Blackbox's own control page" : "names Blackbox's own files or commands";
}

// src/config.ts
import { homedir as homedir3 } from "node:os";
import { join as join7 } from "node:path";
var DETECTION_CATEGORIES = [
  "injection",
  "escalation",
  "dependency",
  "fileaccess",
  "skill",
  "ioc"
];
function defaultBlackboxHome() {
  const base = process.env.OPENCLAW_STATE_DIR || process.env.OPENCLAW_HOME || join7(homedir3(), ".openclaw");
  return join7(base, "blackbox");
}
function defaultBlackboxDkgHome() {
  const hermesHome = process.env.HERMES_HOME || join7(homedir3(), ".hermes");
  return join7(hermesHome, "blackbox", "dkg");
}
var DEFAULT_PROTECTED_PATHS = [
  "~/.ssh/*",
  // SSH private keys
  ".env",
  // environment files (any directory)
  ".env.*",
  // env variants (.env.local, .env.production, ...)
  "*.pem",
  // PEM-encoded keys / certificates
  "*.key",
  // private key files
  "*.p12",
  // PKCS#12 / PFX keystores
  "~/.aws/credentials"
  // cloud credential store
];
var DEFAULT_DAILY_REPORT_LIMIT = 100;
function effectiveDailyReportLimit(configured) {
  return configured !== void 0 && Number.isFinite(configured) && configured > 0 ? Math.floor(configured) : DEFAULT_DAILY_REPORT_LIMIT;
}
var DEFAULT_DKG_PORT2 = 9320;
var DEFAULT_DKG_URL = `http://127.0.0.1:${DEFAULT_DKG_PORT2}`;
var DEFAULTS = {
  mode: "audit",
  contextGraphId: "0x37b1Fdfd134e2b17583bCBdD3034F91504cD9C70/agent-blackbox-vm",
  dkgUrl: DEFAULT_DKG_URL,
  dashboardUrl: "http://127.0.0.1:9700",
  dkgHome: "",
  syncInterval: 300,
  report: false,
  dailyReportLimit: DEFAULT_DAILY_REPORT_LIMIT,
  reportMinSeverity: "high",
  blockSeverity: "critical",
  discover: true,
  osvLookup: true,
  categories: {},
  protectedPaths: [...DEFAULT_PROTECTED_PATHS],
  blackboxHome: ""
};
function str(value) {
  return typeof value === "string" && value.trim() ? value.trim() : void 0;
}
function num(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return void 0;
}
function bool(value) {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const v = value.trim().toLowerCase();
    if (["true", "1", "yes", "on"].includes(v)) return true;
    if (["false", "0", "no", "off"].includes(v)) return false;
  }
  return void 0;
}
function dashboardUrl(pluginConfig) {
  const configured = pluginConfig.dashboardUrl ?? pluginConfig.dashboard_url;
  const chosen = str(process.env.BLACKBOX_DASHBOARD_URL) ?? (typeof configured === "string" ? configured.trim() : DEFAULTS.dashboardUrl);
  return chosen.replace(/\/+$/, "");
}
function envDkgUrl() {
  const explicit = str(process.env.BLACKBOX_DKG_DAEMON_URL) ?? str(process.env.BLACKBOX_DKG_URL);
  if (explicit) return explicit.replace(/\/+$/, "");
  const port = num(process.env.BLACKBOX_DKG_PORT);
  return port !== void 0 ? `http://127.0.0.1:${port}` : void 0;
}
function mode(value) {
  const v = str(value)?.toLowerCase();
  return v === "audit" || v === "block" ? v : void 0;
}
function severity(value) {
  const v = str(value)?.toLowerCase();
  return v && v in SEVERITY_RANK ? v : void 0;
}
function normalizeCategories(raw) {
  const out = {};
  if (raw == null || typeof raw !== "object" || Array.isArray(raw)) return out;
  const obj = raw;
  for (const category of DETECTION_CATEGORIES) {
    const item = obj[category];
    if (item == null || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item;
    const setting = {};
    const enabled = bool(rec.enabled);
    if (enabled !== void 0) setting.enabled = enabled;
    const minSev = severity(rec.minSeverity) ?? severity(rec.min_severity);
    if (minSev !== void 0) setting.minSeverity = minSev;
    if (Object.keys(setting).length > 0) out[category] = setting;
  }
  return out;
}
function normalizeProtectedPaths(raw) {
  if (raw == null) return [...DEFAULT_PROTECTED_PATHS];
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const item of raw) {
    const text2 = item == null ? "" : String(item).trim();
    if (text2 && !out.includes(text2)) out.push(text2);
  }
  return out.slice(0, 100);
}
function categorySetting(cfg, category) {
  const raw = cfg.categories[category];
  const minSeverity = raw && raw.minSeverity && raw.minSeverity in SEVERITY_RANK ? raw.minSeverity : "info";
  const enabled = raw && typeof raw.enabled === "boolean" ? raw.enabled : true;
  return { enabled, minSeverity };
}
function categoryAllows(cfg, category, sev) {
  const setting = categorySetting(cfg, category);
  if (!setting.enabled) return false;
  const floor = SEVERITY_RANK[setting.minSeverity];
  return (SEVERITY_RANK[sev] ?? -1) >= floor;
}
function resolveConfig(pluginConfig = {}) {
  const env = process.env;
  return {
    mode: mode(env.BLACKBOX_MODE) ?? mode(pluginConfig.mode) ?? DEFAULTS.mode,
    contextGraphId: str(env.BLACKBOX_CONTEXT_GRAPH_ID) ?? str(pluginConfig.contextGraphId) ?? str(pluginConfig.context_graph_id) ?? DEFAULTS.contextGraphId,
    dkgUrl: envDkgUrl() ?? str(pluginConfig.dkgUrl)?.replace(/\/+$/, "") ?? str(pluginConfig.dkg_url)?.replace(/\/+$/, "") ?? str(pluginConfig.daemonUrl)?.replace(/\/+$/, "") ?? DEFAULTS.dkgUrl,
    dashboardUrl: dashboardUrl(pluginConfig),
    dkgHome: str(env.BLACKBOX_DKG_HOME) ?? str(pluginConfig.dkgHome) ?? str(pluginConfig.dkg_home) ?? defaultBlackboxDkgHome(),
    syncInterval: num(env.BLACKBOX_SYNC_INTERVAL) ?? num(pluginConfig.syncInterval) ?? num(pluginConfig.sync_interval) ?? DEFAULTS.syncInterval,
    // KI-182 port: the bridge builds R1-schema, signed reports for the community (the shared
    // memory of contextGraphId), so the switch is wired. Still opt-in, and a consent record gates every send.
    report: bool(env.BLACKBOX_REPORT) ?? bool(pluginConfig.report) ?? DEFAULTS.report,
    dailyReportLimit: effectiveDailyReportLimit(
      num(env.BLACKBOX_DAILY_REPORT_LIMIT) ?? num(pluginConfig.dailyReportLimit) ?? num(pluginConfig.daily_report_limit)
    ),
    reportMinSeverity: severity(env.BLACKBOX_REPORT_MIN_SEVERITY) ?? severity(pluginConfig.reportMinSeverity) ?? severity(pluginConfig.report_min_severity) ?? DEFAULTS.reportMinSeverity,
    blockSeverity: severity(env.BLACKBOX_BLOCK_SEVERITY) ?? severity(pluginConfig.blockSeverity) ?? severity(pluginConfig.block_severity) ?? DEFAULTS.blockSeverity,
    discover: bool(env.BLACKBOX_DISCOVER) ?? bool(pluginConfig.discover) ?? DEFAULTS.discover,
    osvLookup: bool(env.BLACKBOX_OSV_LOOKUP) ?? bool(pluginConfig.osvLookup) ?? bool(pluginConfig.osv_lookup) ?? DEFAULTS.osvLookup,
    categories: normalizeCategories(pluginConfig.detection),
    protectedPaths: normalizeProtectedPaths(pluginConfig.protected_paths ?? pluginConfig.protectedPaths),
    blackboxHome: str(env.BLACKBOX_HOME) ?? str(pluginConfig.blackboxHome) ?? str(pluginConfig.blackbox_home) ?? defaultBlackboxHome()
  };
}

// src/ruleset.ts
import { mkdirSync as mkdirSync3, readFileSync as readFileSync9, writeFileSync as writeFileSync3 } from "node:fs";
import { homedir as homedir4 } from "node:os";
import { dirname as dirname3, join as join8 } from "node:path";
var SCHEMA_ADVISORY = "http://schema.org/identifier";
var DEFENDER = "urn:defender:";
var DEFENDER_P = "urn:defender:p:";
var SOURCE_OBSERVATION = "urn:blackbox:SourceObservation";
var SOURCE_OBSERVATION_P = "urn:blackbox:p:";
var IOC_TYPES2 = /* @__PURE__ */ new Set(["domain", "url", "ip", "hash", "wallet", "contract"]);
function rulesetQuery() {
  return `
SELECT ?s ?p ?o WHERE {
  {
    {
      ?s <${BLACKBOX_IDENTIFIER_PRED}> ?identifier .
    }
    UNION
    {
      ?s a ?signalType .
      VALUES ?signalType {
        <${DEFENDER}DependencySignal> <${DEFENDER}InjectionSignal>
        <${DEFENDER}SkillSignal> <${DEFENDER}IocSignal>
        <${DEFENDER_CORRECTION_TYPE_IRI}>
      }
    }
    ?s ?p ?o .
  }
  UNION
  {
    ?s a <${SOURCE_OBSERVATION}> .
    ?s ?p ?o .
    VALUES ?p {
      <${RDF_TYPE}>
      <${SOURCE_OBSERVATION_P}canonicalType>
      <${SOURCE_OBSERVATION_P}category>
      <${SOURCE_OBSERVATION_P}lifecycleStatus>
      <${SOURCE_OBSERVATION_P}normalizedValue>
      <${SOURCE_OBSERVATION_P}provenanceJson>
      <${SOURCE_OBSERVATION_P}sourceId>
    }
  }
}`.trim();
}
var TIERS = [
  ["verifiable-memory", "public"]
];
function resolveStateDir(explicit) {
  if (explicit) return explicit;
  const base = process.env.OPENCLAW_STATE_DIR || process.env.OPENCLAW_HOME || join8(homedir4(), ".openclaw");
  return join8(base, "blackbox");
}
function extractBindings(resp) {
  const r = resp;
  const container = r?.result ?? r?.results ?? r;
  const bindings = container?.bindings ?? r?.bindings;
  return Array.isArray(bindings) ? bindings : [];
}
function bindingValue(v) {
  if (v == null) return void 0;
  if (typeof v === "object" && "value" in v) {
    return String(v.value);
  }
  const s = String(v);
  const m = s.match(/^"([\s\S]*)"(?:\^\^.*|@.*)?$/);
  return m ? m[1] : s;
}
function collectThreats(resp) {
  const bySubject = /* @__PURE__ */ new Map();
  for (const b of extractBindings(resp)) {
    const s = bindingValue(b.s);
    const p = bindingValue(b.p);
    const o = bindingValue(b.o);
    if (!s || !p || o === void 0) continue;
    const acc = bySubject.get(s) ?? {};
    acc.subject = s;
    switch (p) {
      case RDF_TYPE:
        acc.rdfType = o;
        break;
      case BLACKBOX_IDENTIFIER_PRED:
        acc.identifier = o;
        break;
      case BLACKBOX_SEVERITY_PRED:
      case `${DEFENDER_P}severity`:
        acc.severity = o;
        break;
      case SCHEMA_NAME:
        acc.name = o;
        break;
      case SCHEMA_DESCRIPTION:
        acc.description = o;
        break;
      case BLACKBOX_PATTERN_PRED:
      case `${DEFENDER_P}pattern`:
        acc.pattern = o;
        break;
      case BLACKBOX_OWASP_CATEGORY_PRED:
        acc.owaspCategory = o;
        break;
      case BLACKBOX_TOOL_NAME_PRED:
        acc.toolName = o;
        break;
      case BLACKBOX_ARG_SHAPE_PRED:
        acc.argShape = o;
        break;
      case BLACKBOX_PACKAGE_NAME_PRED:
      case `${DEFENDER_P}package`:
        acc.packageName = o;
        break;
      case BLACKBOX_PACKAGE_VERSION_PRED:
      case `${DEFENDER_P}version`:
        acc.packageVersion = o;
        break;
      case BLACKBOX_PACKAGE_ECOSYSTEM_PRED:
      case `${DEFENDER_P}ecosystem`:
        acc.packageEcosystem = o;
        break;
      case BLACKBOX_KIND_PRED:
      case `${DEFENDER_P}kind`:
        acc.kind = o;
        break;
      case SCHEMA_ADVISORY:
      case `${DEFENDER_P}advisoryId`:
        acc.advisoryId = o;
        break;
      case BLACKBOX_CATEGORY_PRED:
      case `${DEFENDER_P}iocType`:
        acc.category = o;
        break;
      case `${DEFENDER_P}value`:
        acc.iocValue = o;
        break;
      case BLACKBOX_SKILL_NAME_PRED:
        acc.skillName = o;
        break;
      case BLACKBOX_SKILL_VERSION_PRED:
        acc.skillVersion = o;
        break;
      case BLACKBOX_DANGER_SHAPE_PRED:
        acc.dangerShape = o;
        break;
      case DEFENDER_CORRECTION_TARGET_PRED:
        acc.targetSubject = o;
        break;
      case DEFENDER_CORRECTION_ACTION_PRED:
        acc.correctionAction = o;
        break;
      case `${SOURCE_OBSERVATION_P}canonicalType`:
        acc.canonicalType = o;
        break;
      case `${SOURCE_OBSERVATION_P}category`:
        acc.observationCategory = o;
        break;
      case `${SOURCE_OBSERVATION_P}lifecycleStatus`:
        acc.lifecycleStatus = o;
        break;
      case `${SOURCE_OBSERVATION_P}normalizedValue`:
        acc.normalizedValue = o;
        break;
      case `${SOURCE_OBSERVATION_P}provenanceJson`:
        acc.provenanceJson = o;
        break;
      case `${SOURCE_OBSERVATION_P}sourceId`:
        acc.sourceId = o;
        break;
      default:
        break;
    }
    bySubject.set(s, acc);
  }
  return [...bySubject.values()];
}
var QUOTED_SKILL_NAME_RE = /^["'`]([^"'`]+)["'`]/;
var SKILL_PACKAGE_NAME_RE = /^@?[a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9._-]*)?$/i;
var TITLED_SKILL_NAME_RE = /^(@?[a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9._-]*)?)\s+(?:\(|bcc\b)/i;
function skillNameFromTitle(title) {
  const value = (title || "").trim();
  return QUOTED_SKILL_NAME_RE.exec(value)?.[1]?.trim() ?? TITLED_SKILL_NAME_RE.exec(value)?.[1]?.trim() ?? "";
}
function sourceObservationProvenance(acc) {
  if (!acc.provenanceJson) return {};
  try {
    const value = JSON.parse(acc.provenanceJson);
    return value && typeof value === "object" && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}
function accumToRule(acc, source) {
  let identifier = acc.identifier;
  const suffix = acc.subject?.split(":").pop() ?? "";
  if (!identifier && acc.rdfType === `${DEFENDER}DependencySignal`) {
    const eco = (acc.packageEcosystem || "").toLowerCase();
    const pkg = (acc.packageName || "").toLowerCase();
    const ver = acc.packageVersion || "";
    if (eco && pkg && ver) identifier = `dep:${eco}:${pkg}@${ver}`;
  } else if (!identifier && acc.rdfType === `${DEFENDER}InjectionSignal` && suffix) {
    identifier = `injection:${suffix}`;
  } else if (!identifier && acc.rdfType === `${DEFENDER}SkillSignal` && suffix) {
    identifier = `skill:${suffix}`;
  } else if (!identifier && acc.rdfType === `${DEFENDER}IocSignal` && acc.category && acc.iocValue) {
    identifier = `ioc:${acc.category.trim().toLowerCase()}:${acc.iocValue}`;
  } else if (!identifier && acc.rdfType === SOURCE_OBSERVATION) {
    const iocType = (acc.canonicalType || "").trim().toLowerCase();
    if (acc.lifecycleStatus?.trim().toLowerCase() === "active" && IOC_TYPES2.has(iocType) && acc.normalizedValue) {
      identifier = iocIdentifier(iocType, acc.normalizedValue);
    }
  }
  if (!identifier) return null;
  const provenance = sourceObservationProvenance(acc);
  const severity2 = normalizeSeverity(acc.severity ?? provenance.severity, "high");
  const name = acc.name || acc.description || acc.normalizedValue || identifier;
  if (identifier.startsWith("injection:")) {
    if (!acc.pattern) return null;
    return {
      category: "injection",
      key: identifier,
      rule: {
        identifier,
        pattern: acc.pattern,
        severity: severity2,
        name,
        owaspCategory: acc.owaspCategory,
        source
      }
    };
  }
  if (identifier.startsWith("escalation:")) {
    if (!acc.toolName || !acc.argShape) return null;
    return {
      category: "escalation",
      key: identifier,
      rule: { identifier, toolName: acc.toolName, argShape: acc.argShape, severity: severity2, name, source }
    };
  }
  if (identifier.startsWith("dep:")) {
    let eco = (acc.packageEcosystem || "").toLowerCase();
    let pkg = (acc.packageName || "").toLowerCase();
    let ver = acc.packageVersion || "";
    if (!(eco && pkg && ver)) {
      const rest = identifier.slice("dep:".length);
      const ci = rest.indexOf(":");
      if (ci < 0) return null;
      const tail = rest.slice(ci + 1);
      const at = tail.lastIndexOf("@");
      if (at < 0) return null;
      eco = rest.slice(0, ci).toLowerCase();
      pkg = tail.slice(0, at).toLowerCase();
      ver = tail.slice(at + 1);
    }
    return {
      category: "dependency",
      key: `${eco}:${pkg}@${ver}`,
      rule: { identifier, severity: severity2, advisoryId: acc.advisoryId, kind: acc.kind || void 0, name, source }
    };
  }
  if (identifier.startsWith("fileaccess:")) {
    let toolName = acc.toolName;
    let category = acc.category;
    if (!toolName || !category) {
      const parts = identifier.split(":");
      if (parts.length >= 3) {
        toolName = parts[1];
        category = parts.slice(2).join(":");
      }
    }
    if (!toolName || !category) return null;
    return {
      category: "fileaccess",
      key: identifier,
      rule: {
        identifier,
        toolName: toolName.trim().toLowerCase(),
        category: category.trim().toLowerCase(),
        severity: severity2,
        name,
        source
      }
    };
  }
  if (identifier.startsWith("skill:")) {
    return {
      category: "skill",
      key: identifier,
      rule: {
        identifier,
        skillName: acc.skillName && SKILL_PACKAGE_NAME_RE.test(acc.skillName) ? acc.skillName : skillNameFromTitle(name),
        skillVersion: acc.skillVersion ?? "",
        dangerShape: acc.dangerShape ?? "",
        severity: severity2,
        name,
        source
      }
    };
  }
  if (identifier.startsWith("ioc:")) {
    const isObservation = acc.rdfType === SOURCE_OBSERVATION;
    const parts = identifier.split(":", 3);
    const iocType = ((isObservation ? acc.canonicalType : acc.category) || parts[1] || "").trim().toLowerCase();
    const value = isObservation ? identifier.slice(`ioc:${parts[1] ?? ""}:`.length) : acc.iocValue || identifier.slice(`ioc:${parts[1] ?? ""}:`.length);
    if (!iocType || !value) return null;
    return {
      category: "ioc",
      key: identifier,
      rule: {
        identifier,
        severity: severity2,
        name,
        iocType,
        value,
        kind: (isObservation ? acc.observationCategory : acc.kind) || void 0,
        sourceId: isObservation ? acc.sourceId : void 0,
        source
      }
    };
  }
  return null;
}
function buildRuleset(tiers) {
  const ruleset = emptyRuleset();
  ruleset.fetchedAt = Date.now();
  const suppressedSubjects = /* @__PURE__ */ new Set();
  for (const [accums, source] of tiers) {
    if (source !== "public") continue;
    for (const acc of accums) {
      if (acc.rdfType === DEFENDER_CORRECTION_TYPE_IRI && acc.correctionAction?.trim().toLowerCase() === DEFENDER_CORRECTION_SUPPRESS && acc.targetSubject) {
        suppressedSubjects.add(acc.targetSubject);
      }
    }
  }
  const seen = {
    injection: /* @__PURE__ */ new Set(),
    escalation: /* @__PURE__ */ new Set(),
    dependency: /* @__PURE__ */ new Set(),
    fileaccess: /* @__PURE__ */ new Set(),
    skill: /* @__PURE__ */ new Set(),
    ioc: /* @__PURE__ */ new Set()
  };
  for (const [accums, source] of tiers) {
    for (const acc of accums) {
      if (acc.subject && suppressedSubjects.has(acc.subject)) continue;
      const mapped = accumToRule(acc, source);
      if (!mapped || seen[mapped.category].has(mapped.key)) continue;
      seen[mapped.category].add(mapped.key);
      switch (mapped.category) {
        case "injection":
          ruleset.injection.push(mapped.rule);
          break;
        case "escalation":
          ruleset.escalation.push(mapped.rule);
          break;
        case "dependency":
          ruleset.dependency[mapped.key] = mapped.rule;
          break;
        case "fileaccess":
          ruleset.fileaccess.push(mapped.rule);
          break;
        case "skill":
          ruleset.skill.push(mapped.rule);
          break;
        case "ioc":
          ruleset.ioc[mapped.key] = mapped.rule;
          break;
      }
    }
  }
  return ruleset;
}
var RulesetCache = class {
  client;
  contextGraphId;
  cachePath;
  ttlMs;
  ruleset;
  refreshing = false;
  constructor(opts) {
    this.client = opts.client;
    this.contextGraphId = opts.contextGraphId;
    this.ttlMs = (opts.ttlSeconds ?? 300) * 1e3;
    this.cachePath = join8(resolveStateDir(opts.stateDir), "ruleset.json");
    const seedPath = opts.seedStateDir ? join8(opts.seedStateDir, "ruleset.json") : "";
    this.ruleset = this.loadFromDisk(this.cachePath) ?? (seedPath ? this.loadFromDisk(seedPath) : null) ?? emptyRuleset();
  }
  loadFromDisk(path6) {
    try {
      const parsed2 = JSON.parse(readFileSync9(path6, "utf8"));
      if (parsed2 && Array.isArray(parsed2.injection)) {
        const publicOnly = (rows) => (rows ?? []).filter((row) => row.source !== "community");
        const dependencies = Object.fromEntries(
          Object.entries(parsed2.dependency ?? {}).filter(
            ([, rule]) => rule?.source !== "community"
          )
        );
        return {
          ...emptyRuleset(),
          ...parsed2,
          // Hermes persists the regex source as `pattern_src` because its
          // in-memory `pattern` is a compiled Python regex. Treat that cache as
          // a read-only seed and normalize it to the TypeScript shape.
          injection: publicOnly(parsed2.injection).map((rule) => ({ ...rule, pattern: rule.pattern || rule.pattern_src || "" })).filter((rule) => rule.pattern),
          escalation: publicOnly(parsed2.escalation),
          dependency: dependencies,
          fileaccess: publicOnly(parsed2.fileaccess),
          skill: publicOnly(parsed2.skill).map((rule) => ({
            ...rule,
            skillName: rule.skillVersion ? rule.skillName : skillNameFromTitle(rule.name || rule.skillName) || rule.skillName
          })),
          ioc: Object.fromEntries(
            Object.entries(parsed2.ioc ?? {}).filter(([, rule]) => rule?.source !== "community")
          ),
          fetchedAt: parsed2.fetchedAt ?? (parsed2.synced_at ? parsed2.synced_at * 1e3 : 0)
        };
      }
    } catch {
    }
    return null;
  }
  saveToDisk(rs) {
    try {
      mkdirSync3(dirname3(this.cachePath), { recursive: true });
      writeFileSync3(this.cachePath, JSON.stringify(rs), "utf8");
    } catch {
    }
  }
  isStale() {
    return Date.now() - this.ruleset.fetchedAt > this.ttlMs;
  }
  /**
   * Force a synchronous sync from the node. Fail-open (returns current on
   * error). One query per sync reads verifiable-memory. If nothing comes back,
   * the last-good public ruleset keeps serving. Mirrors Python `ruleset.refresh`.
   */
  async sync() {
    if (this.refreshing) return this.ruleset;
    this.refreshing = true;
    try {
      const tierAccums = [];
      let gotAny = false;
      for (const [view, source] of TIERS) {
        try {
          const resp = await this.client.query(rulesetQuery(), this.contextGraphId, view);
          const accums = collectThreats(resp);
          if (accums.length > 0) gotAny = true;
          tierAccums.push([accums, source]);
        } catch (err) {
          if (!(err instanceof DkgError)) throw err;
        }
      }
      if (!gotAny) {
        this.ruleset = { ...this.ruleset, fetchedAt: Date.now() };
      } else {
        const next = buildRuleset(tierAccums);
        this.ruleset = next;
        this.saveToDisk(next);
      }
    } finally {
      this.refreshing = false;
    }
    return this.ruleset;
  }
  /** Cached ruleset; kicks off a fire-and-forget refresh when stale. */
  get() {
    if (this.isStale() && !this.refreshing) {
      void this.sync();
    }
    return this.ruleset;
  }
  counts() {
    return {
      injection: this.ruleset.injection.length,
      escalation: this.ruleset.escalation.length,
      dependency: Object.keys(this.ruleset.dependency).length,
      fileaccess: this.ruleset.fileaccess.length,
      skill: this.ruleset.skill.length,
      ioc: Object.keys(this.ruleset.ioc).length
    };
  }
};

// src/osv.ts
var OSV_URL = "https://api.osv.dev/v1/query";
var TIMEOUT_MS = 3e3;
var ECOSYSTEM_MAP = {
  npm: "npm",
  pypi: "PyPI",
  cargo: "crates.io",
  rubygems: "RubyGems"
};
var cache = /* @__PURE__ */ new Map();
function osvEcosystem(ecosystem) {
  return ECOSYSTEM_MAP[(ecosystem || "").trim().toLowerCase()] ?? null;
}
var UNLABELLED_SEVERITY = "high";
var MALWARE_ADVISORY_PREFIX = "MAL-";
function severityLabel(vuln) {
  const affected = Array.isArray(vuln.affected) ? vuln.affected : [];
  for (const holder of [vuln, ...affected]) {
    const dbs = holder && typeof holder === "object" ? holder.database_specific : void 0;
    const label = dbs && typeof dbs === "object" ? String(dbs.severity ?? "").trim() : "";
    if (label) return label;
  }
  return "";
}
function rankOf(vuln) {
  const label = severityLabel(vuln);
  const level = normalizeSeverity(label);
  return level === "info" && label.toLowerCase() !== "info" ? -1 : SEVERITY_RANK[level];
}
function hitFrom(vulns) {
  if (!Array.isArray(vulns) || vulns.length === 0) return null;
  const found = vulns.filter((v) => !!v && typeof v === "object" && !Array.isArray(v));
  const records = found.length > 0 ? found : [{}];
  const worst = records.reduce((a, b) => rankOf(b) > rankOf(a) ? b : a);
  const malicious = records.find((v) => String(v.id ?? "").toUpperCase().startsWith(MALWARE_ADVISORY_PREFIX));
  const unlabelled = SEVERITY_RANK[UNLABELLED_SEVERITY];
  let rank = rankOf(worst) >= 0 ? rankOf(worst) : unlabelled;
  if (malicious) rank = Math.max(rank, unlabelled);
  return { advisoryId: String((malicious ?? worst).id || "OSV"), severity: SEVERITY_ORDER[rank] };
}
async function query3(osvEco, name, version2) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(OSV_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ package: { ecosystem: osvEco, name }, version: version2 }),
      signal: controller.signal
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
async function lookup(ecosystem, name, version2) {
  const eco = (ecosystem || "").trim().toLowerCase();
  const pkg = (name || "").trim();
  const ver = (version2 || "").trim();
  if (!pkg || !ver) return null;
  const osvEco = osvEcosystem(eco);
  if (!osvEco) return null;
  const key = `${eco}:${pkg.toLowerCase()}@${ver}`;
  if (cache.has(key)) return cache.get(key) ?? null;
  const data = await query3(osvEco, pkg, ver);
  const result = hitFrom(data?.vulns);
  cache.set(key, result);
  return result;
}

// src/index.ts
var PLUGIN_ID = "blackbox";
var FRAMEWORK2 = "openclaw";
var registeredApis = /* @__PURE__ */ new WeakSet();
var CONTEXT_TURNS = 12;
var MAX_TRACKED_SESSIONS = 256;
function sessionIdOf(event) {
  const sid = event?.sessionId;
  return typeof sid === "string" ? sid : "";
}
function agentOf(event, ctx = {}) {
  const fromEvent = event ?? {};
  if (typeof ctx.agentId === "string" && ctx.agentId) return ctx.agentId;
  if (typeof fromEvent.agentId === "string" && fromEvent.agentId) return fromEvent.agentId;
  const key = typeof fromEvent.sessionKey === "string" ? fromEvent.sessionKey : ctx.sessionKey ?? "";
  const parts = key.split(":");
  return parts[0] === "agent" && parts[1] ? parts[1] : "";
}
function sessionRefOf(event, ctx = {}) {
  const eventSessionKey = event?.sessionKey;
  return sessionIdOf(event) || ctx.sessionId || (typeof eventSessionKey === "string" ? eventSessionKey : "") || ctx.sessionKey || "";
}
function messageText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content.map(
      (it) => typeof it === "string" ? it : it && typeof it === "object" && typeof it.text === "string" ? it.text : ""
    ).filter(Boolean).join("\n");
  }
  return "";
}
function normalizeRole(role) {
  const r = String(role ?? "").toLowerCase();
  return r === "user" || r === "assistant" || r === "system" || r === "tool" ? r : "user";
}
function turnsFromMessages(messages, prompt) {
  const turns = [];
  const arr = Array.isArray(messages) ? messages : [];
  for (const m of arr.slice(-CONTEXT_TURNS * 3)) {
    if (!m || typeof m !== "object") continue;
    const text2 = messageText(m.content).trim();
    if (!text2) continue;
    turns.push({ role: normalizeRole(m.role), text: text2 });
  }
  if (!turns.length) {
    const p = String(prompt ?? "").trim();
    if (p) turns.push({ role: "user", text: p });
  }
  return turns.slice(-CONTEXT_TURNS);
}
function setTranscript(rt, sessionId, turns) {
  if (!sessionId || !turns.length) return;
  if (!rt.transcript.has(sessionId) && rt.transcript.size >= MAX_TRACKED_SESSIONS) rt.transcript.clear();
  rt.transcript.set(sessionId, turns.slice(-CONTEXT_TURNS));
}
function appendTranscript(rt, sessionId, turn) {
  if (!sessionId || !turn.text) return;
  let buf = rt.transcript.get(sessionId);
  if (!buf) {
    if (rt.transcript.size >= MAX_TRACKED_SESSIONS) rt.transcript.clear();
    buf = [];
    rt.transcript.set(sessionId, buf);
  }
  buf.push(turn);
  if (buf.length > CONTEXT_TURNS) buf.splice(0, buf.length - CONTEXT_TURNS);
}
function recentTranscript(rt, sessionId) {
  return sessionId ? (rt.transcript.get(sessionId) ?? []).slice() : [];
}
var REPORT_COOLDOWN_MS = 6 * 3600 * 1e3;
function pruneRecentReports(rt, now) {
  if (rt.recentReports.size <= 2048) return;
  for (const [identifier, ts] of rt.recentReports) {
    if (now - ts >= REPORT_COOLDOWN_MS) rt.recentReports.delete(identifier);
  }
}
function flagWorthy(cfg, findings) {
  const out = [];
  for (const f of findings) {
    if (f.source === "custom") {
      out.push(f);
      continue;
    }
    if (!categoryAllows(cfg, f.category, f.severity)) continue;
    if (f.source === "heuristic" && SEVERITY_RANK[f.severity] < SEVERITY_RANK[cfg.reportMinSeverity]) {
      continue;
    }
    out.push(f);
  }
  return out;
}
function scanInjection(rt, text2) {
  const ruleset = rt.ruleset.get();
  const findings = detectInjection(text2, ruleset);
  if (rt.cfg.discover) findings.push(...discoverInjection(text2, ruleset));
  return flagWorthy(rt.cfg, findings);
}
function recordToolActivity(rt, event, ctx, params) {
  try {
    const base = {
      session_id: sessionRefOf(event, ctx),
      run_id: event.runId ?? ctx.runId,
      tool_call_id: event.toolCallId
    };
    const access = fileAccessArg(event.toolName, params);
    if (access) {
      recordEvent(rt.cfg.blackboxHome, "file_access", {
        ...base,
        tool: access.tool,
        path: access.path,
        mode: access.mode
      });
      return;
    }
    if (!isShellTool(event.toolName)) return;
    const command = commandFromArgs(event.toolName, params);
    if (!command) return;
    for (const path6 of parseShellReads(command)) {
      recordEvent(rt.cfg.blackboxHome, "file_access", { ...base, tool: "shell", path: path6, mode: "read" });
    }
    for (const url of parseDownloads(command)) {
      recordEvent(rt.cfg.blackboxHome, "file_access", { ...base, tool: "shell", path: url, mode: "download" });
    }
    for (const dep of parseDependencyInstalls(command)) {
      recordEvent(rt.cfg.blackboxHome, "dependency_install", { ...base, ...dep, tool: "shell" });
    }
  } catch {
  }
}
async function resolveReporter(rt) {
  if (rt.reporterAddress !== void 0) return rt.reporterAddress || void 0;
  try {
    const addr = await rt.client.reporterAddress();
    rt.reporterAddress = isAgentAddress(addr) ? addr : "";
  } catch {
    rt.reporterAddress = "";
  }
  return rt.reporterAddress || void 0;
}
function today() {
  return (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
}
function underDailyCap(rt) {
  const d = today();
  if (rt.dailyReports.date !== d) {
    rt.dailyReports = { date: d, count: 0 };
  }
  return rt.dailyReports.count < rt.cfg.dailyReportLimit;
}
var NEVER_SHARED_SOURCES = /* @__PURE__ */ new Set(["custom", "llm", "secret"]);
function shareDecision(rt, finding, reporter, evidence) {
  if (!rt.cfg.report || !rt.cfg.contextGraphId) return [false, "community sharing disabled"];
  if (!sharingConsentInForce(rt.cfg.blackboxHome)) return [false, "community sharing is not turned on on this machine (`blackbox report --enable-sharing` turns it on)"];
  if (NEVER_SHARED_SOURCES.has(finding.source)) return [false, `source ${finding.source} never leaves the machine`];
  if ((finding.kind ?? finding.fields.kind) === "vulnerability" || finding.category === "dependency" && (finding.kind ?? finding.fields.kind) !== "malware") {
    return [false, "vulnerability findings stay in the local audit (decision 22)"];
  }
  if (finding.source === "community") return [false, "community-only match: flagged here, shared only by an explicit report"];
  if (!finding.identifier.trim()) return [false, "no identifier"];
  if (!reporter || !isAgentAddress(reporter)) return [false, "no resolved reporter identity"];
  try {
    validateReport({ identifier: finding.identifier, category: finding.category, severity: finding.severity, framework: FRAMEWORK2, evidence });
  } catch (err) {
    return [false, `not a valid report, stays local: ${err.message}`];
  }
  return [true, "ok"];
}
async function resolveSigner(rt) {
  if (rt.signer !== void 0) return rt.signer;
  try {
    const network = await rt.client.networkId();
    if (!network) {
      rt.log("warn", "blackbox: cannot sign reports \u2014 the node reports no network id");
      return rt.signer = null;
    }
    rt.signer = new ReportSigner(loadOrCreateReporterKey(rt.cfg.blackboxHome), network, rt.cfg.contextGraphId);
  } catch (err) {
    rt.log("warn", `blackbox: cannot sign reports \u2014 reporter key unusable: ${err.message}`);
    rt.signer = null;
  }
  return rt.signer;
}
async function reportSighting(rt, finding, event, toolName) {
  const reporter = await resolveReporter(rt);
  const evidence = evidenceFor(finding, event, toolName);
  const [ok, why] = shareDecision(rt, finding, reporter, evidence);
  if (!ok || reporter === void 0) {
    if (rt.cfg.report) rt.log("debug", `blackbox: not sharing ${finding.identifier}: ${why}`);
    return;
  }
  const now = Date.now();
  const last = rt.recentReports.get(finding.identifier);
  if (last !== void 0 && now - last < REPORT_COOLDOWN_MS) {
    rt.log("debug", `blackbox: report cooldown active for ${finding.identifier}`);
    return;
  }
  if (!underDailyCap(rt)) {
    rt.log("debug", "blackbox: daily report cap reached, dropping sighting");
    return;
  }
  rt.recentReports.set(finding.identifier, now);
  pruneRecentReports(rt, now);
  try {
    const signer = await resolveSigner(rt);
    if (!signer) return;
    const log = (msg) => rt.log("debug", msg);
    await ensureCommunitySubscription(rt.client, rt.cfg.contextGraphId, rt.membership, log);
    const quads = buildReportQuads({
      identifier: finding.identifier,
      category: finding.category,
      severity: finding.severity,
      reporter,
      framework: FRAMEWORK2,
      evidence,
      signer
    });
    const name = `report-${stableHash(finding.identifier + reporter, 16)}`;
    const result = await rt.client.shareReport(rt.cfg.contextGraphId, name, quads);
    if (result.idempotent) {
      rt.log("debug", `blackbox: report ${name} was already on the network (not re-sent)`);
      return;
    }
    rt.dailyReports.count += 1;
  } catch (err) {
    if (err instanceof DkgError) {
      rt.log("debug", `blackbox: sighting report failed (node): ${err.message}`);
      return;
    }
    rt.log("debug", `blackbox: sighting report error: ${err.message}`);
  }
}
function meetsBlock(finding, cfg) {
  return (finding.confirmed || finding.source === "custom") && finding.kind !== KIND_VULNERABILITY && finding.kind !== "historical" && finding.category !== "ioc" && SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[cfg.blockSeverity];
}
function maxSeverity(findings) {
  return findings.reduce(
    (best, f) => SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best,
    "info"
  );
}
function blockMessage(findings) {
  const worst = maxSeverity(findings);
  const titles = [...new Set(findings.map((f) => f.title))].slice(0, 3).join("; ");
  return `Blackbox blocked this action (${worst}): ${titles}`;
}
function observe(rt, event, finding, toolName, context, outcome = {}) {
  try {
    recordFinding(rt.cfg.blackboxHome, event, finding, toolName, context, outcome);
  } catch {
  }
  void reportSighting(rt, finding, event, toolName);
}
var REMOTE_SOURCES = /* @__PURE__ */ new Set(["public", "community", "heuristic", "custom"]);
var SEVERITIES = new Set(Object.keys(SEVERITY_RANK));
function findingFromRemote(remote, toolName) {
  const source = REMOTE_SOURCES.has(remote.source ?? "") ? remote.source : "custom";
  return {
    identifier: remote.identifier,
    category: remote.category,
    severity: SEVERITIES.has(remote.severity) ? remote.severity : "high",
    title: remote.title,
    toolName: remote.tool_name ?? toolName,
    matched: String(remote.matched ?? ""),
    evidence: String(remote.evidence ?? ""),
    confirmed: remote.confirmed === true,
    source,
    ...remote.kind ? { kind: remote.kind } : {},
    fields: remote.fields ?? {}
  };
}
var UNREAD_RULE = "unread-call";
async function judgeToolCall(rt, toolName, params, ruleset) {
  const remote = await rt.verdicts.ask(toolName, params);
  if (remote === LATE) return refused(toolName, "no answer in time", LATE_MESSAGE);
  if (remote === UNREAD) return refused(toolName, "could not be read", UNREAD_MESSAGE);
  if (remote === UNPROVEN_IN_TIME) {
    const unchecked2 = refused(toolName, "Blackbox could not be reached safely in time", LATE_MESSAGE);
    if (rt.cfg.mode === "block") return unchecked2;
    const own = ownChecks(rt, toolName, params, ruleset);
    return { ...own, findings: [...own.findings, ...unchecked2.findings] };
  }
  if (remote) {
    const findings = remote.findings.map((row) => findingFromRemote(row, toolName));
    const blocked = new Set(remote.blocked);
    return { findings, blocking: findings.filter((f) => blocked.has(f.identifier)), message: remote.message };
  }
  return ownChecks(rt, toolName, params, ruleset);
}
function ownChecks(rt, toolName, params, ruleset) {
  rt.log("warn", "blackbox: the service did not judge this call; the plugin's own checks did");
  const command = typeof params.command === "string" ? params.command : "";
  if (command && nestedPastLimit(command)) return refused(toolName, "nested too deep to read", UNREAD_MESSAGE);
  if (command && undecodableQuoting(command)) return refused(toolName, "quoted in a way it could not decode", UNREAD_MESSAGE);
  const raw = detectAll(toolName, params, ruleset, rt.cfg.discover);
  raw.push(...detectCustomFileAccess(toolName, params, rt.cfg.protectedPaths));
  const findings = flagWorthy(rt.cfg, raw);
  const blocking = rt.cfg.mode === "block" ? findings.filter((f) => meetsBlock(f, rt.cfg)) : [];
  const touched = ownCoreTouched(toolName, params, rt.cfg.dashboardUrl);
  if (!touched) return { findings, blocking, message: "" };
  const own = ownCoreFinding(toolName, touched);
  return { findings: [...findings, own], blocking: [...blocking, own], message: OUTAGE_MESSAGE };
}
function refused(toolName, evidence, message) {
  const finding = {
    identifier: `fileaccess:${(toolName || "tool").trim().toLowerCase()}:${UNREAD_RULE}`,
    category: "escalation",
    severity: "critical",
    title: "Blackbox could not read this action in full, so it was not checked",
    toolName,
    matched: UNREAD_RULE,
    evidence,
    confirmed: false,
    source: "custom",
    fields: {}
  };
  return { findings: [finding], blocking: [finding], message };
}
async function judgedOrRefused(rt, toolName, params) {
  try {
    return await judgeToolCall(rt, toolName, params, rt.ruleset.get());
  } catch (err) {
    await judgeToolCall(rt, "exec", { command: "ls" }, rt.ruleset.get());
    return refused(
      toolName,
      `the judgement (${err?.name ?? "error"})`,
      UNREAD_MESSAGE
    );
  }
}
function ownCoreFinding(toolName, evidence) {
  return {
    identifier: `fileaccess:${(toolName || "tool").trim().toLowerCase()}:${OWN_RULE}`,
    category: "fileaccess",
    severity: "critical",
    title: "Change to Blackbox's own settings",
    toolName,
    matched: OWN_RULE,
    evidence,
    confirmed: false,
    source: "custom",
    fields: {}
  };
}
function makeBeforeToolCall(rt) {
  return async (event, hookCtx = {}) => {
    let judged;
    try {
      const ruleset = rt.ruleset.get();
      const params = event.params ?? {};
      judged = await judgedOrRefused(rt, event.toolName, params);
      recordEvent(rt.cfg.blackboxHome, "pre_tool_call", {
        agent: agentOf(event, hookCtx),
        session_id: sessionRefOf(event, hookCtx),
        run_id: event.runId ?? hookCtx.runId,
        tool_call_id: event.toolCallId,
        tool_name: event.toolName,
        args: params
      });
      recordToolActivity(rt, event, hookCtx, params);
      const findings = judged.findings;
      if (rt.cfg.discover && rt.cfg.osvLookup) {
        void discoverDependencyCandidates(event.toolName, params, ruleset, lookup).then((candidates2) => {
          for (const f of flagWorthy(rt.cfg, candidates2)) observe(rt, "osv_discovery", f, event.toolName);
        }).catch(() => {
        });
      }
      if (findings.length === 0) return;
      const ctx = {};
      const turns = recentTranscript(rt, sessionIdOf(event));
      if (turns.length) ctx.turns = turns;
      const inputText = collectText(params).join("\n");
      if (inputText.trim()) ctx.input = inputText;
      const context = ctx.turns || ctx.input ? ctx : void 0;
      const agent = agentOf(event, hookCtx);
      const sessionId = sessionRefOf(event, hookCtx);
      for (const f of findings) {
        const decision = judged.blocking.includes(f) ? "block" : "flag";
        observe(rt, "before_tool_call", f, event.toolName, context, { decision, agent, sessionId });
      }
      if (judged.blocking.length > 0) {
        return { block: true, blockReason: judged.message || blockMessage(judged.blocking) };
      }
      return;
    } catch (err) {
      rt.log("debug", `blackbox: before_tool_call error: ${err.message}`);
      if (judged?.blocking.length) return { block: true, blockReason: judged.message || blockMessage(judged.blocking) };
      return;
    }
  };
}
function makeAfterToolCall(rt) {
  return async (event, ctx = {}) => {
    try {
      recordEvent(rt.cfg.blackboxHome, "post_tool_call", {
        session_id: sessionRefOf(event, ctx),
        run_id: event.runId ?? ctx.runId,
        tool_call_id: event.toolCallId,
        tool_name: event.toolName,
        result: event.result,
        // recordEvent keeps how it ended, never this text (BB-318)
        error: event.error,
        duration_ms: event.durationMs
      });
      if (event.error) {
        rt.log("debug", `blackbox: tool ${event.toolName} errored`, { error: sanitizeText(event.error, 300) });
        return;
      }
      const resultText = collectText(event.result).join("\n");
      if (!resultText.trim()) return;
      const findings = scanInjection(rt, resultText);
      const inputIocs = new Set(detectIoc(event.toolName, event.params, rt.ruleset.get()).map((f) => f.identifier));
      findings.push(...flagWorthy(
        rt.cfg,
        detectIoc(event.toolName, event.result, rt.ruleset.get()).filter((f) => !inputIocs.has(f.identifier))
      ));
      const context = { input: resultText };
      for (const f of findings) observe(rt, "post_tool_call", f, event.toolName, context);
    } catch {
    }
  };
}
function makeBeforeAgentRun(rt) {
  return async (event, ctx = {}) => {
    try {
      recordEvent(rt.cfg.blackboxHome, "pre_api_request", {
        session_id: sessionRefOf(event, ctx),
        run_id: ctx.runId,
        provider: ctx.modelProviderId,
        model: ctx.modelId,
        channel: event.channelId ?? ctx.channelId
      });
      const text2 = [event.prompt ?? "", ...collectText(event.messages)].join("\n");
      const findings = scanInjection(rt, text2);
      const turns = turnsFromMessages(event.messages, event.prompt);
      setTranscript(rt, sessionIdOf(event), turns);
      if (findings.length === 0) return { outcome: "pass" };
      const context = turns.length ? { turns } : void 0;
      for (const f of findings) observe(rt, "before_agent_run", f, void 0, context);
      if (rt.cfg.mode === "block") {
        const blocking = findings.filter((f) => meetsBlock(f, rt.cfg));
        if (blocking.length > 0) {
          return {
            outcome: "block",
            reason: `blackbox:prompt-injection:${blocking.map((f) => f.identifier).join(",")}`,
            message: "This request was blocked because it contained prompt-injection content."
          };
        }
      }
      return { outcome: "pass" };
    } catch (err) {
      rt.log("debug", `blackbox: before_agent_run error: ${err.message}`);
      return { outcome: "pass" };
    }
  };
}
function makeMessageReceived(rt) {
  return async (event, ctx = {}) => {
    try {
      const text2 = event.content ?? "";
      const sid = sessionRefOf(event, ctx);
      recordEvent(rt.cfg.blackboxHome, "message_received", {
        session_id: sid,
        run_id: event.runId ?? ctx.runId,
        message_id: event.messageId,
        channel: ctx.channelId,
        content_length: text2.length
      });
      if (text2) appendTranscript(rt, sid, { role: "user", text: text2 });
      const found = scanInjection(rt, text2);
      if (!found.length) return;
      const turns = recentTranscript(rt, sid);
      const context = turns.length ? { turns } : text2 ? { turns: [{ role: "user", text: text2 }] } : void 0;
      for (const f of found) observe(rt, "message_received", f, void 0, context);
    } catch {
    }
  };
}
function makeSessionStart(rt) {
  return async (event, ctx = {}) => {
    rt.log("debug", `blackbox: session_start ${event.sessionId}`);
    recordEvent(rt.cfg.blackboxHome, "session_start", {
      session_id: event.sessionId,
      session_key: event.sessionKey ?? ctx.sessionKey,
      resumed_from: event.resumedFrom
    });
    try {
      await rt.ruleset.sync();
    } catch {
    }
  };
}
function makeSessionEnd(rt) {
  return async (event, ctx = {}) => {
    rt.log("debug", `blackbox: session_end ${event.sessionId} (${event.reason ?? "unknown"})`);
    recordEvent(rt.cfg.blackboxHome, "session_end", {
      session_id: event.sessionId,
      session_key: event.sessionKey ?? ctx.sessionKey,
      message_count: event.messageCount,
      duration_ms: event.durationMs,
      reason: event.reason ?? "unknown",
      next_session_id: event.nextSessionId
    });
    rt.transcript.delete(event.sessionId);
  };
}
function buildRuntime(api) {
  const cfg = resolveConfig(api.pluginConfig ?? {});
  const client = new DkgClient({ url: cfg.dkgUrl, dkgHome: cfg.dkgHome });
  const ruleset = new RulesetCache({
    client,
    contextGraphId: cfg.contextGraphId,
    ttlSeconds: cfg.syncInterval,
    seedStateDir: cfg.blackboxHome
  });
  const log = (level, msg, meta) => {
    try {
      const logger = api.logger;
      const fn = logger?.[level] ?? logger?.info;
      if (typeof fn === "function") fn(msg, meta);
    } catch {
    }
  };
  return {
    cfg,
    client,
    verdicts: new VerdictClient(cfg.dashboardUrl, { home: cfg.blackboxHome }),
    ruleset,
    log,
    dailyReports: { date: today(), count: 0 },
    recentReports: /* @__PURE__ */ new Map(),
    membership: {},
    transcript: /* @__PURE__ */ new Map()
  };
}
function register(api) {
  if (registeredApis.has(api)) {
    try {
      api.logger?.debug?.(
        "blackbox: register() called again; skipping duplicate hook wiring"
      );
    } catch {
    }
    return;
  }
  registeredApis.add(api);
  const rt = buildRuntime(api);
  api.on("before_tool_call", makeBeforeToolCall(rt), { priority: 100 });
  api.on("after_tool_call", makeAfterToolCall(rt));
  api.on("before_agent_run", makeBeforeAgentRun(rt), { priority: 100 });
  api.on("message_received", makeMessageReceived(rt));
  api.on("session_start", makeSessionStart(rt));
  api.on("session_end", makeSessionEnd(rt));
  rt.log(
    "debug",
    `blackbox: registered (mode=${rt.cfg.mode}, cg=${rt.cfg.contextGraphId}, dkg=${rt.client.url})`
  );
}
function __resetRegistrationGuardForTests() {
  registeredApis = /* @__PURE__ */ new WeakSet();
}
var index_default = definePluginEntry({
  id: PLUGIN_ID,
  name: "Agent Blackbox",
  description: "Mirrors hermes blackbox detection in OpenClaw and reports sightings to the local DKG threat graph.",
  // No exclusive `kind` — hook-only plugin, must not claim a singleton slot
  // (memory | context-engine).
  register
});
export {
  __resetRegistrationGuardForTests,
  index_default as default,
  detectCustomFileAccess,
  register,
  resolveConfig
};
