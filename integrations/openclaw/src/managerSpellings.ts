/**
 * How a package manager may be spelled in a command: its program, what stands before its verb, and the verb — the
 * OpenClaw runtime's copy of `plugins/blackbox/kernel/threat_ids/manager_spellings.py` (the canonical side; read its
 * module doc for the source of every table). Held to it by `tests/parity/shell_files_fixtures.json` ("installs").
 *
 * Usage:
 *   const at = verbAt("cargo", ["cargo", "+nightly", "-q", "install", "x"], 1, new Set(["install", "add"]));   // 3
 *   verb("gem", "ins");   // "install"
 */
const VERSIONED = /^(pip|gem)\d+(?:\.\d+)*$/;
/** npm's verb → every other word npm takes for it. */
const NPM_WORDS: Record<string, string> = {
  "install": "ad add i in ins inst insta instal isnt isnta isntal isntall",
  "install-test": "install-t install-te install-tes it",
  "install-ci-test": "cit sit si install-ci install-ci- install-ci-t install-ci-te install-ci-tes clean-install- clean-install-t clean-install-te clean-install-tes clean-install-test",
  "ci": "clean-install install-cl install-cle install-clea install-clean isntall- isntall-c isntall-cl isntall-cle isntall-clea isntall-clean ic",
  "update": "u ud udp udpa udpat udpate up upd upda updat upg upgr upgra upgrad upgrade",
  "exec": "exe x",
  "init": "cr cre crea creat create ini inn inni innit",
  "link": "lin ln",
};
const NPM_VERBS = new Map(Object.entries(NPM_WORDS).flatMap(([name, words]) => words.split(" ").map((word) => [word, name] as const)));
/** gem's verb → its shortest beginning that names no other command. */
const GEM_VERBS: ReadonlyArray<readonly [string, string]> = [["install", "ins"], ["update", "up"], ["exec", "ex"]];
const wordSet = (words: string): ReadonlySet<string> => new Set(words.trim().split(/\s+/));
/** npm's options whose next word is their value, by the definitions of npm 11 and 12 (one only some versions know is left out). */
const NPM_VALUES = wordSet(
  "_auth access also audit-level auth-type before browser ca cache cache-max cache-min cafile call cert cidr cpu " +
  "depth diff diff-dst-prefix diff-src-prefix diff-unified editor expect-result-count fetch-retries " +
  "fetch-retry-factor fetch-retry-maxtimeout fetch-retry-mintimeout fetch-timeout git globalconfig heading " +
  "https-proxy include init-author-email init-author-name init-author-url init-license init-module init-type " +
  "init-version init.author.email init.author.name init.author.url init.license init.module init.version " +
  "install-strategy key libc local-address location lockfile-version loglevel logs-dir logs-max maxsockets message " +
  "node-gyp node-options noproxy omit only os otp pack-destination package prefix preid provenance-file proxy " +
  "registry replace-registry-host save-prefix sbom-format sbom-type scope script-shell searchexclude searchlimit " +
  "searchopts searchstaleness shell tag tag-version-prefix umask user-agent userconfig viewer which workspace ",
);
/** npm's short names for options with a value (`-C` is `--prefix`, `-L` `--location`, `-m` `--message`). */
const NPM_SHORT_VALUES = wordSet("C L c m w reg enjoy-by");
/** The words npm and pnpm take as a flag's value when they follow it (`--global true`, `--color always`). */
const FLAG_VALUES = wordSet("true false always");
/** Every other manager → its options whose next word is their value: PER MANAGER, one letter is a flag for one only. */
const VALUE_OPTIONS = new Map(Object.entries({
  pnpm:
    "-C --dir --filter -F --filter-prod --reporter --loglevel --registry --store-dir --virtual-store-dir --global-dir " +
    "--global-bin-dir --config-dir --modules-dir --lockfile-dir --cache-dir --state-dir --userconfig --prefix " +
    "--package --allow-build --network-concurrency --child-concurrency --workspace-concurrency --node-linker " +
    "--hoist-pattern --public-hoist-pattern --resolution-mode --package-import-method --use-node-version --tag --otp " +
    "--cpu --os --libc --fetch-retries --fetch-timeout --minimum-release-age --save-catalog-name --proxy " +
    "--https-proxy",
  yarn:
    "--cwd --cache-folder --modules-folder --global-folder --preferred-cache-folder --link-folder --mutex --registry " +
    "--prefix --use-yarnrc --network-concurrency --network-timeout --proxy --https-proxy --otp --tag --access --mode " +
    "--package",
  bun:
    "--cwd --registry --cache-dir --backend --concurrent-scripts --network-concurrency --omit --filter --ca --cafile " +
    "--cpu --os --linker --minimum-release-age --package",
  deno:
    "-c --config --import-map --lock --root -n --name --cert -L --log-level --seed --location",
  pip:
    "-r --requirement -c --constraint -e --editable -t --target --platform --python-version --implementation --abi " +
    "--root --prefix --src --upgrade-strategy --install-option --global-option --build-option -C --config-settings " +
    "--config-setting --no-binary --only-binary --progress-bar -i --index-url --extra-index-url -f --find-links --log " +
    "--proxy --retries --timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature " +
    "--use-deprecated --python --report --group --keyring-provider --root-user-action --resume-retries " +
    "--uploaded-prior-to",
  uv:
    "-r --requirements --requirement -c --constraints --constraint -e --editable -m --marker --optional --group " +
    "--only-group --no-group --bounds --rev --tag --branch --extra --no-extra --package --script --no-install-package " +
    "--index --default-index -i --index-url --extra-index-url -f --find-links --index-strategy --keyring-provider -P " +
    "--upgrade-package --upgrade-group --resolution --prerelease --prerelease-package --fork-strategy --exclude-newer " +
    "--exclude-newer-package --no-sources-package --reinstall-package --link-mode -C --config-setting " +
    "--config-settings --config-settings-package --no-build-isolation-package --no-build-package --no-binary-package " +
    "--cache-dir --refresh-package -p --python --color --allow-insecure-host --directory --project --config-file " +
    "--env-file --python-platform --python-version -t --target --prefix -b --build-constraints --overrides --override " +
    "--excludes --torch-backend --no-binary --only-binary --with-requirements --with-editable --from",
  pipx:
    "--python -i --index-url --pip-args --suffix --preinstall --spec --backend --fetch-python",
  pipenv:
    "--python -i --index --extra-pip-args --pypi-mirror --categories -r --requirements -e --editable",
  poetry:
    "-C --directory -P --project -G --group -E --extras --python --platform --source --markers --with --without " +
    "--only -e --editable",
  pdm:
    "-p --project -c --config -G --group -L --lockfile --venv -e --editable --override",
  rye:
    "--features --git --path --url --tag --branch --rev --pyproject -p --python --include-dep --extra-requirement " +
    "--pin",
  cargo:
    "-Z -C --config --color --index --registry --git --branch --tag --rev --path --root --message-format --bin " +
    "--example -F --features -j --jobs --profile --target --target-dir --rename -m --manifest-path -p --package " +
    "--base --lockfile-path",
  go:
    "-C -mod -modfile -overlay -p -ldflags -gcflags -asmflags -tags -toolexec -exec -compiler -installsuffix -pkgdir " +
    "-buildmode -pgo -covermode -coverpkg -gccgoflags -o",
  gem:
    "--platform -v --version -i --install-dir -n --bindir --build-root -P --trust-policy --without -B " +
    "--bulk-threshold -s --source --config-file --target-rbconfig -C --system --gem",
  brew:
    "--cc --env --appdir --fontdir --language --bottle-arch --only-json",
  bundle:
    "--gemfile --path --with --without -j --jobs --retry -g --group -s --source -v --version --git --branch --ref " +
    "--glob",
}).map(([manager, options]) => [manager, wordSet(options)] as const));
/** Options of one manager that take a value only under these of its commands: a flag elsewhere (`uv add --no-binary x`). */
const VALUE_ONLY_UNDER = new Map([["uv", new Map([
  ["--no-binary", wordSet("pip")], ["--only-binary", wordSet("pip")], ["-m", wordSet("add")],
  ["--script", wordSet("add remove sync lock export tree")],
])]]);
/** Flags every manager may have before its verb: the next word is never their value. */
const COMMON_FLAGS = wordSet("-q --quiet -s --silent -v -vv --verbose -V --version -h --help -g --global -y --yes -n --offline --locked --frozen --debug");
/** The managers' programs that only run a package → the manager whose options they take. */
const RUNNERS = new Map([["npx", "npm"], ["pnpx", "pnpm"], ["bunx", "bun"], ["uvx", "uv"]]);
/** Options of a command that runs a package that name the package itself; the plain word after them is its command. */
const PACKAGE_OPTIONS = new Map(Object.entries({
  npm: "-p --package", pnpm: "--package", yarn: "-p --package", bun: "-p --package", uv: "--from", pipx: "--spec", gem: "-g --gem",
}).map(([manager, options]) => [manager, wordSet(options)] as const));

/** The manager `word` runs, in small letters, without its folder or version suffix (`pip3.12` is `pip`). */
export function program(word: string): string {
  const name = word.slice(word.lastIndexOf("/") + 1).toLowerCase();
  return VERSIONED.exec(name)?.[1] ?? name;
}

/** The command `word` is to `manager`, by its full name; a word it takes for no other command as it is. */
export function verb(manager: string, word: string): string {
  const said = word.toLowerCase();
  if (manager === "npm") return NPM_VERBS.get(said) ?? said;
  if (manager !== "gem") return said;
  if (said === "i") return "install";
  return GEM_VERBS.find(([name, shortest]) => said.startsWith(shortest) && name.startsWith(said))?.[0] ?? said;
}

/** `takesValue` for npm, as its option parser reads `word`: in letters run together, one with a value takes the letter after it. */
function npmTakesValue(word: string): boolean {
  const name = word.replace(/^-+/, "");
  if (NPM_SHORT_VALUES.has(name) || NPM_VALUES.has(name)) return true;
  if (word.startsWith("--") || !/^\p{L}+$/u.test(name) || name === "desc") return false;
  let pending = false;
  for (const letter of name) pending = !pending && NPM_SHORT_VALUES.has(letter);
  return pending;
}

/**
 * Whether the option `word` of `manager` (a runner's: `npx` too) has its value in the next word. An option not known is
 * a flag: read as taking a value, it would hide the package after it. A plain word is no option. `command` is the
 * manager's own first verb (`pip` of `uv pip install`; "" before it and for a runner).
 */
export function takesValue(manager: string, word: string, command = ""): boolean {
  const owner = RUNNERS.get(manager) ?? manager;
  if (word.includes("=") || !word.startsWith("-")) return false;
  if (owner === "npm") return npmTakesValue(word);
  const only = VALUE_ONLY_UNDER.get(owner);
  const options = new Set([...VALUE_OPTIONS.get(owner) ?? []].filter((option) => only?.get(option)?.has(command) ?? true));
  if (owner === "go") return options.has(word) || options.has(word.replace("--", "-"));
  // short letters run together (`-qr FILE`): the last one's value, unless one before it takes the rest as its own
  return options.has(word) || (/^-\p{L}{2,}$/u.test(word) && options.has(`-${word.at(-1)}`)
    && ![...word.slice(1, -1)].some((letter) => options.has(`-${letter}`)));
}

/** Whether `option` (without its value) of a command of `manager` that runs a package names that package. */
export function namesPackage(manager: string, option: string): boolean {
  return PACKAGE_OPTIONS.get(RUNNERS.get(manager) ?? manager)?.has(option) ?? false;
}

/**
 * Where the verb of `manager` stands in `words` from `start`: past a toolchain, its options and their values.
 * `words.length` when only options follow. `verbs`, the full names the caller reads, settle an option not known: the
 * word after it is its value when one of them comes only after that.
 */
export function verbAt(manager: string, words: string[], start: number, verbs: ReadonlySet<string>): number {
  let at = start;
  if (manager === "cargo" && /^\+./s.test(words[at] ?? "")) at += 1;
  const isVerb = (index: number): boolean => index < words.length && verbs.has(verb(manager, words[index]!));
  while (at < words.length && words[at]!.startsWith("-")) {
    const word = words[at]!;
    const valued = takesValue(manager, word) || ((manager === "npm" || manager === "pnpm") && FLAG_VALUES.has(words[at + 1] ?? ""));
    const unknown = !word.includes("=") && !COMMON_FLAGS.has(word);
    at += valued || (unknown && !isVerb(at + 1) && isVerb(at + 2)) ? 2 : 1;
  }
  return Math.min(at, words.length);
}
