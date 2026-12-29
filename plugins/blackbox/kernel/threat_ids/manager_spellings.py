"""How a package manager may be spelled in a command: its program, what stands before its verb, and the verb. The ONE
definition the check of named installs and the check of lockfile installs read (LES-137, BB-330).

* **The program**: a path and a version suffix taken off (``~/.cargo/bin/cargo``, ``pip3.12``, ``gem3.1``).
* **Before the verb**: rustup's ``+toolchain`` and the manager's own options, some with a value
  (``pip --proxy URL install``).
* **The verb**: npm and RubyGems accept any beginning of a command that names one command only (``npm upd``,
  ``gem ins``), and npm a table of short names and misspellings too.

Pure words, no reading of files. Source of each table: npm ``lib/utils/cmd-list.js`` (11.6, 11.20 and 12.0 agree),
``Gem::CommandManager#find_command``, npm's option definitions, and ``--help`` of pip, cargo, uv and gem; the options of
pnpm, yarn, bun, deno, pipx, pipenv, poetry, pdm, rye, go, brew and bundler from their documentation.

Usage::

    words = ["cargo", "+nightly", "-q", "install", "ripgrep"]
    manager = manager_spellings.program(words[0])                              # "cargo"
    at = manager_spellings.verb_at(manager, words, 1, {"install", "add"})      # 3
    manager_spellings.verb(manager, words[at])                                 # "install"
"""

from __future__ import annotations

import re
from typing import Container

_VERSIONED = re.compile(r"^(pip|gem)\d+(?:\.\d+)*$")
#: npm's verb → every other word npm takes for it.
_NPM_WORDS = {
    "install": "ad add i in ins inst insta instal isnt isnta isntal isntall",
    "install-test": "install-t install-te install-tes it",
    "install-ci-test": ("cit sit si install-ci install-ci- install-ci-t install-ci-te install-ci-tes clean-install- "
                        "clean-install-t clean-install-te clean-install-tes clean-install-test"),
    "ci": "clean-install install-cl install-cle install-clea install-clean isntall- isntall-c isntall-cl isntall-cle isntall-clea isntall-clean ic",
    "update": "u ud udp udpa udpat udpate up upd upda updat upg upgr upgra upgrad upgrade",
    "exec": "exe x",
    "init": "cr cre crea creat create ini inn inni innit",
    "link": "lin ln",
}
_NPM_VERBS = {word: name for name, words in _NPM_WORDS.items() for word in words.split()}
#: gem's verb → its shortest beginning that names no other command (``in`` is also ``info``, ``e`` ``environment``).
_GEM_VERBS = {"install": "ins", "update": "up", "exec": "ex"}
#: npm's options whose next word is their value, by the definitions of npm 11 and 12. One that only some versions know
#: is left out: an older npm reads the word after it as the verb or a package.
_NPM_VALUES = frozenset((
    "_auth access also audit-level auth-type before browser ca cache cache-max cache-min cafile call cert cidr cpu depth "
    "diff diff-dst-prefix diff-src-prefix diff-unified editor expect-result-count fetch-retries fetch-retry-factor "
    "fetch-retry-maxtimeout fetch-retry-mintimeout fetch-timeout git globalconfig heading https-proxy include "
    "init-author-email init-author-name init-author-url init-license init-module init-type init-version init.author.email "
    "init.author.name init.author.url init.license init.module init.version install-strategy key libc local-address "
    "location lockfile-version loglevel logs-dir logs-max maxsockets message node-gyp node-options noproxy omit only os "
    "otp pack-destination package prefix preid provenance-file proxy registry replace-registry-host save-prefix "
    "sbom-format sbom-type scope script-shell searchexclude searchlimit searchopts searchstaleness shell tag "
    "tag-version-prefix umask user-agent userconfig viewer which workspace "
).split())
#: npm's short names for options with a value (``-C`` is ``--prefix``, ``-L`` ``--location``, ``-m`` ``--message``).
_NPM_SHORT_VALUES = frozenset({"C", "L", "c", "m", "w", "reg", "enjoy-by"})
#: The words npm and pnpm take as a flag's value when they follow it (``--global true``, ``--color always``).
_FLAG_VALUES = frozenset({"true", "false", "always"})
#: Every other manager → its options whose next word is their value, before its verb or after. PER MANAGER: one letter
#: is a flag for one and takes a value for another (pip's ``-r FILE``, gem's ``-r``), and a flag read as taking a value
#: swallows the package's name.
_VALUE_OPTIONS = {manager: frozenset(options.split()) for manager, options in {
    "pnpm": ("-C --dir --filter -F --filter-prod --reporter --loglevel --registry --store-dir --virtual-store-dir --global-dir "
             "--global-bin-dir --config-dir --modules-dir --lockfile-dir --cache-dir --state-dir --userconfig --prefix --package "
             "--allow-build --network-concurrency --child-concurrency --workspace-concurrency --node-linker --hoist-pattern "
             "--public-hoist-pattern --resolution-mode --package-import-method --use-node-version --tag --otp --cpu --os --libc "
             "--fetch-retries --fetch-timeout --minimum-release-age --save-catalog-name --proxy --https-proxy"),
    "yarn": ("--cwd --cache-folder --modules-folder --global-folder --preferred-cache-folder --link-folder --mutex --registry "
             "--prefix --use-yarnrc --network-concurrency --network-timeout --proxy --https-proxy --otp --tag --access --mode "
             "--package"),
    "bun": ("--cwd --registry --cache-dir --backend --concurrent-scripts --network-concurrency --omit --filter --ca --cafile --cpu "
            "--os --linker --minimum-release-age --package"),
    "deno": "-c --config --import-map --lock --root -n --name --cert -L --log-level --seed --location",
    "pip": ("-r --requirement -c --constraint -e --editable -t --target --platform --python-version --implementation --abi --root "
            "--prefix --src --upgrade-strategy --install-option --global-option --build-option -C --config-settings --config-setting "
            "--no-binary --only-binary --progress-bar -i --index-url --extra-index-url -f --find-links --log --proxy --retries "
            "--timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature --use-deprecated --python "
            "--report --group --keyring-provider --root-user-action --resume-retries --uploaded-prior-to"),
    "uv": ("-r --requirements --requirement -c --constraints --constraint -e --editable -m --marker --optional --group --only-group "
           "--no-group --bounds --rev --tag --branch --extra --no-extra --package --script --no-install-package --index "
           "--default-index -i --index-url --extra-index-url -f --find-links --index-strategy --keyring-provider -P "
           "--upgrade-package --upgrade-group --resolution --prerelease --prerelease-package --fork-strategy --exclude-newer "
           "--exclude-newer-package --no-sources-package --reinstall-package --link-mode -C --config-setting --config-settings "
           "--config-settings-package --no-build-isolation-package --no-build-package --no-binary-package --cache-dir "
           "--refresh-package -p --python --color --allow-insecure-host --directory --project --config-file --env-file "
           "--python-platform --python-version -t --target --prefix -b --build-constraints --overrides --override --excludes "
           "--torch-backend --no-binary --only-binary --with-requirements --with-editable --from"),
    "pipx": "--python -i --index-url --pip-args --suffix --preinstall --spec --backend --fetch-python",
    "pipenv": "--python -i --index --extra-pip-args --pypi-mirror --categories -r --requirements -e --editable",
    "poetry": "-C --directory -P --project -G --group -E --extras --python --platform --source --markers --with --without --only -e --editable",
    "pdm": "-p --project -c --config -G --group -L --lockfile --venv -e --editable --override",
    "rye": "--features --git --path --url --tag --branch --rev --pyproject -p --python --include-dep --extra-requirement --pin",
    "cargo": ("-Z -C --config --color --index --registry --git --branch --tag --rev --path --root --message-format --bin --example -F "
              "--features -j --jobs --profile --target --target-dir --rename -m --manifest-path -p --package --base --lockfile-path"),
    "go": ("-C -mod -modfile -overlay -p -ldflags -gcflags -asmflags -tags -toolexec -exec -compiler -installsuffix -pkgdir "
           "-buildmode -pgo -covermode -coverpkg -gccgoflags -o"),
    "gem": ("--platform -v --version -i --install-dir -n --bindir --build-root -P --trust-policy --without -B --bulk-threshold -s "
            "--source --config-file --target-rbconfig -C --system --gem"),
    "brew": "--cc --env --appdir --fontdir --language --bottle-arch --only-json",
    "bundle": "--gemfile --path --with --without -j --jobs --retry -g --group -s --source -v --version --git --branch --ref --glob",
}.items()}
#: Options of one manager that take a value only under these of its commands, by ``uv <command> --help``: a flag elsewhere
#: (``uv pip install --no-binary numpy x``, but ``uv add --no-binary x``).
_VALUE_ONLY_UNDER = {"uv": {"--no-binary": {"pip"}, "--only-binary": {"pip"}, "-m": {"add"},
                            "--script": {"add", "remove", "sync", "lock", "export", "tree"}}}
#: Flags every manager may have before its verb: the next word is never their value.
_COMMON_FLAGS = frozenset("-q --quiet -s --silent -v -vv --verbose -V --version -h --help -g --global -y --yes -n --offline --locked --frozen --debug".split())
#: The managers' programs that only run a package → the manager whose options they take.
_RUNNERS = {"npx": "npm", "pnpx": "pnpm", "bunx": "bun", "uvx": "uv"}
#: Options of a command that runs a package that name the package itself; the plain word after them is its command.
_PACKAGE_OPTIONS = {"npm": {"-p", "--package"}, "pnpm": {"--package"}, "yarn": {"-p", "--package"}, "bun": {"-p", "--package"},
                    "uv": {"--from"}, "pipx": {"--spec"}, "gem": {"-g", "--gem"}}


def program(word: str) -> str:
    """The manager *word* runs, in small letters, without its folder or version suffix (``pip3.12`` is ``pip``)."""
    name = word.rsplit("/", 1)[-1].lower()
    versioned = _VERSIONED.match(name)
    return versioned.group(1) if versioned else name


def verb(manager: str, word: str) -> str:
    """The command *word* is to *manager*, by its full name; a word it takes for no other command as it is."""
    word = word.lower()
    if manager == "npm":
        return _NPM_VERBS.get(word, word)
    if manager == "gem":
        return "install" if word == "i" else next(
            (name for name, shortest in _GEM_VERBS.items() if word.startswith(shortest) and name.startswith(word)), word)
    return word


def _npm_takes_value(word: str) -> bool:
    """:func:`takes_value` for npm, as its option parser (nopt) reads *word*: any number of dashes, its short names, and
    short letters run together, where a letter with a value takes the letter after it (``-gC d``, but not ``-Cg d``;
    ``-desc`` is ``--description``)."""
    name = word.lstrip("-")
    if word.startswith("--") or name in _NPM_SHORT_VALUES or name in _NPM_VALUES or not name.isalpha() or name == "desc":
        return name in _NPM_SHORT_VALUES or name in _NPM_VALUES
    pending = False
    for letter in name:
        pending = not pending and letter in _NPM_SHORT_VALUES
    return pending


def takes_value(manager: str, word: str, command: str = "") -> bool:
    """Whether the option *word* of *manager* (a runner's: ``npx`` too) has its value in the next word, under *command*, the
    manager's own first verb (``pip`` of ``uv pip install``; "" before it and for a runner). An option not known
    is a flag: read as taking a value, it would hide the package after it. A plain word is no option."""
    manager = _RUNNERS.get(manager, manager)
    if "=" in word or not word.startswith("-"):
        return False
    if manager == "npm":
        return _npm_takes_value(word)
    only = _VALUE_ONLY_UNDER.get(manager, {})
    options = _VALUE_OPTIONS.get(manager, frozenset()) - {option for option, under in only.items() if command not in under}
    if manager == "go":
        return word in options or word.replace("--", "-", 1) in options
    # short letters run together (``-qr FILE``): the last one's value, unless one before it takes the rest as its own
    return word in options or (len(word) > 2 and word[1:].isalpha() and f"-{word[-1]}" in options
                               and not any(f"-{letter}" in options for letter in word[1:-1]))


def names_package(manager: str, option: str) -> bool:
    """Whether *option* (without its value) of a command of *manager* that runs a package names that package
    (``npx --package NAME cmd``, ``uvx --from NAME cmd``)."""
    return option in _PACKAGE_OPTIONS.get(_RUNNERS.get(manager, manager), ())


def verb_at(manager: str, words: list[str], start: int, verbs: Container[str]) -> int:
    """Where the verb of *manager* stands in *words* from *start*: past a toolchain, its options and their values (a
    folder named like a verb is still a folder: ``npm --prefix exec install x``). ``len(words)`` when only options
    follow. *verbs*, the full names the caller reads, settle an option this module does not know, or npm's versions read
    differently (``--cac``, ``--no-ca``): the word after it is its value when one of them comes only after that."""
    at = start
    if manager == "cargo" and at < len(words) and words[at].startswith("+") and len(words[at]) > 1:
        at += 1

    def is_verb(index: int) -> bool:
        return index < len(words) and verb(manager, words[index]) in verbs

    while at < len(words) and words[at].startswith("-"):
        word = words[at]
        valued = takes_value(manager, word) or (manager in ("npm", "pnpm") and words[at + 1:at + 2] and words[at + 1] in _FLAG_VALUES)
        unknown = "=" not in word and word not in _COMMON_FLAGS
        at += 2 if valued or (unknown and not is_verb(at + 1) and is_verb(at + 2)) else 1
    return min(at, len(words))


__all__ = ["names_package", "program", "takes_value", "verb", "verb_at"]
