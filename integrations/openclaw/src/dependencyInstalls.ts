/**
 * Which packages a shell command installs by name — the OpenClaw runtime's copy of
 * `plugins/blackbox/detection/command_line/dependency_installs.py` (the canonical side; read its
 * module doc for the why of every rule). `pip install evil==1.0` is pypi `evil` `1.0`.
 *
 * The words are the shell's own (`splitWords`, the ONE lexer in shellFiles.ts), so quoting or
 * escaping a name changes nothing: `pip install e"v"il`, `ev\il` and `npm install e''vil` all
 * install `evil`. A requirement is read the way pip reads it — extras and every comparison taken
 * off the name; only an exact pin (`==` / `===`) gives a version. An option's value
 * (`-r req.txt`, `--index-url URL`, `--registry URL`) is never a package.
 *
 * Held to the Python by `tests/parity/shell_files_fixtures.json` ("installs") through
 * `test/shell-files-parity.mjs`, and by `identifier_fixtures.json` ("dependencyParses").
 *
 * Usage:
 *   parseDependencyInstalls('pip install "evil[x]>=1" requests==2.31.0')
 *   // [{ ecosystem: "pypi", name: "evil", version: "" }, { ecosystem: "pypi", name: "requests", version: "2.31.0" }]
 */
import { namesPackage, program, takesValue, verb, verbAt } from "./managerSpellings.js";
import { SEPARATORS, splitWords } from "./shellFiles.js";

export interface ParsedPackage {
  ecosystem: string;
  name: string;
  version: string;
}

/** The cheap gate, read with quotes and backslashes taken out: no manager word, no parse. */
const MANAGER_WORD = /(?<![\p{L}\p{N}_])(?:pip|uv|uvx|pipx|npm|pnpm|yarn|bun|bunx|npx|cargo|gem|brew)/iu;
// Python's `$` (no MULTILINE) also matches just before a final newline: `(?=\n?$)` is that in JS.
const PYTHON = /^python(?:\d+(?:\.\d+)*)?(?=\n?$)/;
/** manager → {subcommand (or "" for none): ecosystem}. */
const MANAGERS: Record<string, Record<string, string>> = {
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
  brew: { install: "homebrew" },
};
/** Two-word subcommands: `uv pip install`, `uv tool install|run`, `yarn global add`. */
const DEEPER: Record<string, readonly string[]> = { "uv pip": ["install"], "uv tool": ["install", "run"], "yarn global": ["add"] };
/** Subcommands that run the first package they name; every later word is its own argument. */
const RUNS_FIRST = new Set(["", "run", "dlx", "exec"]);
/** Options of a pypi runner whose value names packages it installs too (`uvx --with a,b tool`). */
const WITH_OPTIONS = new Set(["--with", "--with-editable", "-w"]);
/** A PEP 508 requirement: the name, optional extras, then an optional version clause. */
const REQUIREMENT = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*((?:===|==|~=|!=|>=|<=|<|>|@|;).*)?(?=\n?$)/;
const EXACT_PIN = /^===?\s*([A-Za-z0-9._+!-]+)\s*(?:;.*)?(?=\n?$)/;
/** One exact version as gem and cargo write it (`1.0.4`, `= 1.0.4`); a range is none. */
const EXACT_VERSION = /^=?\s*v?(\d[A-Za-z0-9._+-]*)$/;
const NOT_A_NAME = ["http://", "https://", "/", ".", "~", "git+", "file:", "@git"];
const ARCHIVE_ENDINGS = [".whl", ".tar.gz", ".tgz", ".zip", ".gem"];
const NPM_NAME = /^(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/;
const OTHER_NAME = /^[A-Za-z0-9._+/-]+$/;

/** The one version `version` names, or "" for a range or nothing (what it brings can not be told). */
function exact(version: string): string {
  return EXACT_VERSION.exec(version.trim())?.[1] ?? "";
}

/**
 * The value glued to `word` and whether the next word is its value, when `word` is the option that gives the version of
 * the packages an install names, else null: gem's `-v X`, `-vX`, `--version X`, cargo's `--version X` and `--vers X`.
 */
function versionOption(word: string, ecosystem: string): { value: string; next: boolean } | null {
  if (ecosystem !== "rubygems" && ecosystem !== "cargo") return null;
  const equals = word.indexOf("=");
  const option = equals < 0 ? word : word.slice(0, equals);
  if (option.length >= "--vers".length && "--version".startsWith(option)) {
    return { value: equals < 0 ? "" : word.slice(equals + 1), next: equals < 0 };
  }
  // gem's `-v`, alone or after flags run together with it (`-Nv 1.0`)
  const letters = ecosystem === "rubygems" ? /^-[NfwElrbVqu]*v(.*)/s.exec(word) : null;
  return letters && { value: letters[1]!, next: !letters[1] };
}

/** The exact version an option of the install whose words begin at `start` gives its packages, or "". */
function versionGiven(words: string[], start: number, ecosystem: string): string {
  let given = "";
  for (let index = start; index < words.length && !SEPARATORS.has(words[index]!) && words[index] !== "--"; index += 1) {
    const option = versionOption(words[index]!, ecosystem);
    if (option) given = exact(option.next ? words[index + 1] ?? "" : option.value);
  }
  return given;
}

/** `{name, version}` for one install word in `ecosystem`, or null when it names no package. */
function packageOf(raw: string, ecosystem: string): { name: string; version: string } | null {
  const token = raw.trim();
  if (!token || NOT_A_NAME.some((prefix) => token.startsWith(prefix)) || ARCHIVE_ENDINGS.some((end) => token.toLowerCase().endsWith(end))) {
    return null;
  }
  const colon = ecosystem === "rubygems" ? token.indexOf(":") : -1;
  if (colon >= 0) {   // gem install name:1.2.3
    const name = token.slice(0, colon);
    return REQUIREMENT.test(name) ? { name, version: exact(token.slice(colon + 1)) } : null;
  }
  if (ecosystem === "pypi" || ecosystem === "rubygems") {
    const found = REQUIREMENT.exec(token);
    if (!found) return null;
    const pin = EXACT_PIN.exec(found[2] ?? "");
    return { name: found[1]!, version: pin ? pin[1]! : "" };
  }
  const at = token.lastIndexOf("@");
  if (at > 0) {   // a scoped npm name starts with @
    const version = token.slice(at + 1);
    return { name: token.slice(0, at), version: ecosystem === "cargo" ? exact(version) || version : version };   // name@=1.2.3
  }
  return (ecosystem === "npm" ? NPM_NAME : OTHER_NAME).test(token) ? { name: token, version: "" } : null;
}

/** One install in a command's words: `before` is where the words before its verb begin, `start` where its own do. */
interface Install {
  manager: string;
  ecosystem: string;
  /** The subcommand by its full name, "" for a runner (`npx`). */
  sub: string;
  /** The manager's first verb (`pip` of `uv pip install`), "" for a runner. */
  command: string;
  before: number;
  start: number;
}

/** The install a manager word at `index` begins, or null. */
function managerAt(words: string[], index: number): Install | null {
  let name = program(words[index]!);
  if (PYTHON.test(name) && words[index + 1] === "-m" && index + 2 < words.length) {
    index += 2;
    name = program(words[index]!);
  }
  const table = Object.hasOwn(MANAGERS, name) ? MANAGERS[name]! : null;
  if (!table) return null;
  const before = index + 1;
  if (Object.hasOwn(table, "")) return { manager: name, ecosystem: table[""]!, sub: "", command: "", before, start: before };
  const verbFrom = (start: number, verbs: Iterable<string>): [number, string] => {
    const found = verbAt(name, words, start, new Set(verbs));
    return [found, found < words.length ? verb(name, words[found]!) : ""];
  };
  const seconds = Object.keys(DEEPER).filter((key) => key.startsWith(`${name} `)).map((key) => key.slice(name.length + 1));
  const [at, sub] = verbFrom(before, [...Object.keys(table), ...seconds]);
  const deeper = Object.hasOwn(DEEPER, `${name} ${sub}`) ? DEEPER[`${name} ${sub}`]! : null;
  if (deeper) {
    const [then, third] = verbFrom(at + 1, deeper);
    return deeper.includes(third) ? { manager: name, ecosystem: name === "uv" ? "pypi" : "npm", sub: third, command: sub, before, start: then + 1 } : null;
  }
  return Object.hasOwn(table, sub) ? { manager: name, ecosystem: table[sub]!, sub, command: sub, before, start: at + 1 } : null;
}

/**
 * What the option `word` of `install` tells, `next` being the word after it: the packages it names, whether they are the
 * package a runner runs (`npx --package x cmd`), and whether `next` is its value.
 */
function readOption(word: string, next: string, install: Install): { names: string[]; packaged: boolean; valued: boolean } {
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

/** Each word of `install` (its words end at `end`) that names a package, options and their values told apart. */
function* namesOf(words: string[], install: Install, end: number): Generator<string> {
  const { before, start } = install;
  const runs = RUNS_FIRST.has(install.sub);
  // The options before the verb name no package, but for a runner's `--package` (`npm --package x exec -- cmd`).
  const early = runs ? words.slice(before, Math.max(before, start - 1)) : [];
  const said = [...early, ...words.slice(start, end)];
  let packaged = false;   // an option named the package a runner runs: the first plain word is then its command
  for (let at = 0; at < said.length; at += 1) {
    if (said[at]!.startsWith("-")) {
      const option = readOption(said[at]!, said[at + 1] ?? "", install);
      packaged ||= option.packaged;
      yield* option.names;
      if (option.valued) at += 1;
    } else if (at >= early.length) {
      if (packaged) return;
      yield said[at]!;
      if (runs) return;   // `npx pkg arg…`: the rest are its arguments
    }
  }
}

/**
 * Every package `command` installs by name, as `[{ecosystem, name, version}, ...]` in order, each
 * once (see the module doc). Empty when the command installs nothing by name.
 */
export function parseDependencyInstalls(command: string): ParsedPackage[] {
  if (!command || !MANAGER_WORD.test(command.replace(/["'\\]/g, ""))) return [];
  const words = splitWords(command);
  const out: ParsedPackage[] = [];
  const seen = new Set<string>();
  let index = 0;
  while (index < words.length) {
    const install = managerAt(words, index);
    if (!install) { index += 1; continue; }
    const { ecosystem, start } = install;
    let end = start;
    while (end < words.length && !SEPARATORS.has(words[end]!)) end += 1;
    const given = versionGiven(words, start, ecosystem);
    for (const name of namesOf(words, install, end)) {
      const parsed = packageOf(name, ecosystem);
      if (!parsed) continue;
      parsed.version ||= given;
      const key = `${ecosystem}:${parsed.name.toLowerCase()}:${parsed.version}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ ecosystem, name: parsed.name, version: parsed.version });
      }
    }
    index = Math.max(end, index + 1);
  }
  return out;
}
