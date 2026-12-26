"""An install is an install in every spelling its manager accepts (BB-330).

``gem i NAME`` and ``cargo +nightly install NAME`` were not read as installs at all, so in Block mode a package listed
as malware in every version went through and nothing was recorded. The same held for any shortening RubyGems and npm
accept (``gem inst``, ``npm upd``), for a manager option with a value in front of the verb (``pip --proxy URL install
NAME``), and for the installs that name no package but take a whole lockfile (``npm clean-install``, ``npm ins``).

The spellings are the managers' own: npm's ``lib/utils/cmd-list.js`` (11.6, 11.20 and 12.0 agree), RubyGems'
``Gem::CommandManager#find_command`` and the ``--help`` of pip, cargo and uv.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_dependency, parse_dependency_installs
from plugins.blackbox.detection.manifests.commands import install_sites
from plugins.blackbox.ruleset import Ruleset

NAMED = {
    "rubygems": ["gem i", "gem ins", "gem inst", "gem insta", "gem instal", "gem install", "gem up", "gem update", "gem exec",
                 "gem --config-file f install", "gem -q i", "gem3.1 install"],
    "cargo": ["cargo +nightly install", "cargo +stable add", "cargo +1.80.0 install", "cargo +nightly -q install",
              "cargo --color never install", "cargo -Z unstable-options install", "cargo -q install",
              "rustup run nightly cargo install", "~/.cargo/bin/cargo +nightly install"],
    "npm": ["npm ins", "npm inst", "npm isntal", "npm upd", "npm upgrad", "npm exe", "npm link", "npm ln", "npm install-t",
            "npm --color always i", "npm --color i", "npm --global true i", "npm --loglevel error i",
            "npm --prefix exec install", "bun --cwd x add", "pnpm -w add", "npm -p i", "npm -P i", "pnpm --color always add",
            "pnpm --reporter silent add", "pnpm upgrade", "yarn --cache-folder d add", "yarn --cwd d workspace w add",
            "bun --cwd d add", "deno i"],
    "pypi": ["pip --proxy http://p.test install", "pip --timeout 5 install", "pip --log f install", "pip --cache-dir d install",
             "pip --python p install", "pip3.12 --retries 2 install", "python3 -m pip --proxy http://p.test install",
             "uv --color never add", "uv --directory d add", "uv pip --python p install", "uv tool -q install",
             "uv --config-file f tool run", "poetry --directory d add", "poetry -P d add", "pdm -p d add"],
}


@pytest.mark.parametrize("ecosystem, start", [(ecosystem, start) for ecosystem, starts in NAMED.items() for start in starts])
def test_every_spelling_of_an_install_names_its_package(ecosystem, start):
    assert parse_dependency_installs(f"{start} evil") == [{"ecosystem": ecosystem, "name": "evil", "version": ""}]
    rules = Ruleset(dependency={f"{ecosystem}:evil@*": {"identifier": f"dep:{ecosystem}:evil@*", "severity": "critical", "name": "x"}})
    assert [found.identifier for found in detect_dependency("Bash", {"command": f"{start} evil"}, rules)] == [f"dep:{ecosystem}:evil@*"]


#: Commands where an option stands beside the name: a letter is a flag for one manager and takes a value for another.
BESIDE_OPTIONS = {
    "npm": ["npm i -f evil", "npm i -p evil", "npm i -gf evil", "npm i -C d evil", "npm i -gC d evil", "npm i --audit-level high evil",
            "npm --audit-level high i evil", "npm --fetch-retries 3 i evil", "npm -w a i evil", "npm --regis http://r.test i evil",
            "npm --forc i evil", "npm --unknown i evil", "npm --no-registry i evil", "npm -reg http://r.test i evil", "npm -desc i evil",
            # npm versions differ on these: an older one reads the option as a flag, or the short beginning as another one
            "npm --allow-directory i evil", "npm --allow-directory d i evil", "npm --no-ca zzz i evil", "npm --cac d i evil",
            "pnpm add -w evil", "pnpm add -r evil", "pnpm add -wD evil", "pnpm add -C d evil", "pnpm --filter x add evil",
            "pnpm --some-new-option v add evil", "yarn add -W evil", "yarn add -f evil", "bun add -f evil", "bun add -d evil",
            "npx --package evil cmd", "npx --package=evil cmd", "npx -p evil cmd", "npx -y --package evil -- cmd", "npm exec --package=evil -- cmd",
            "npm exec --package evil -- cmd", "npm --package=evil exec -- cmd", "npm --package evil exec -- cmd", "npx -c cmd evil",
            "pnpm --package=evil dlx cmd", "yarn dlx -p evil cmd", "bunx --package evil cmd", "npx --loglevel error evil"],
    "cargo": ["cargo install -f evil", "cargo --target-dir d install evil", "cargo install --target-dir d evil", "cargo install -j 4 evil",
              "cargo install --profile p evil", "cargo install --index u evil", "cargo install --target t evil", "cargo add -p m evil",
              "cargo add -F derive evil", "cargo install -qj 4 evil"],
    "rubygems": ["gem install -f evil", "gem install -r evil", "gem i -N evil", "gem install -g evil", "gem install -w evil",
                 "gem install --platform ruby evil", "gem install -P HighSecurity evil", "gem i -s http://r.test evil", "gem i -i d evil",
                 "gem exec -g evil cmd", "gem --norc i evil"],
    "homebrew": ["brew install -f evil", "brew install -s evil", "brew install -v evil", "brew install --cask evil"],
    "go": ["go get -t evil", "go get -u evil", "go install -v evil", "go install -ldflags -s evil", "go install -tags x evil"],
    "pypi": ["pip install -t d evil", "pip install -qr r.txt evil", "pip install -v evil", "pip install -C k=v evil", "pip install --report r evil",
             "uv add -p 3.12 evil", "uv add --no-binary evil", "uv tool install --no-binary evil", "uvx --no-binary evil",
             "uv tool run --no-binary evil", "uv pip install --no-binary numpy evil", "uv pip install --only-binary numpy evil",
             "uv run --script --with evil s.py", "uv run -m --with evil json", "uv run --no-binary --with evil s.py",
             "uv add --script s.py evil", "uv add -m x evil", "uvx --from evil cmd", "uv tool run --from evil cmd", "uvx -p 3.12 evil", "pipx run --spec evil cmd",
             "pipx install --python 3.12 evil", "poetry add -G dev evil", "pdm add -G dev evil", "pdm add -d evil", "pipenv install -d evil"],
}


@pytest.mark.parametrize("ecosystem, command", [(ecosystem, command) for ecosystem, all_ in BESIDE_OPTIONS.items() for command in all_])
def test_an_option_never_hides_the_package_and_its_value_is_never_one(ecosystem, command):
    assert parse_dependency_installs(command) == [{"ecosystem": ecosystem, "name": "evil", "version": ""}]


def test_an_exact_version_is_read_after_every_spelling():
    for command in ("gem i evil -v 1.2.0", "gem ins evil:1.2.0", "gem i -Nv 1.2.0 evil", "gem i -r evil --version 1.2.0",
                    "cargo +nightly install evil --version 1.2.0", "cargo +nightly add evil@=1.2.0", "npx --package evil@1.2.0 cmd",
                    "npm --audit-level high upd evil@1.2.0", "uvx --from evil==1.2.0 cmd"):
        [found] = parse_dependency_installs(command)
        assert (found["name"], found["version"]) == ("evil", "1.2.0"), command


def test_every_package_an_option_names_is_read():
    assert [each["name"] for each in parse_dependency_installs("npx -p a --package=b --package c cmd arg")] == ["a", "b", "c"]
    assert [each["name"] for each in parse_dependency_installs("npx cmd --package a")] == ["cmd"]   # after the command: its own words


@pytest.mark.parametrize("command", ["npm --loglevel error i --audit-level high", "npm i -C d", "npm i -f", "npm ci --fetch-retries 3", "pnpm i -r"])
def test_an_options_value_does_not_make_a_lockfile_install_a_named_one(command):
    [site] = install_sites(command, folder="/work")
    assert site.named == () and site.folder == ("/work/d" if "-C" in command else "/work")


@pytest.mark.parametrize("start", ["npm cr", "npm crea", "npm inn", "npm innit"])
def test_every_spelling_of_npm_init_runs_the_create_package(start):
    assert parse_dependency_installs(f"{start} evil") == [{"ecosystem": "npm", "name": "create-evil", "version": ""}]


@pytest.mark.parametrize("command", [
    "gem in evil",                      # ambiguous (info, install): RubyGems refuses it
    "gem u evil", "gem uninstall evil", "gem info evil", "gem list evil", "gem unpack evil",
    "npm un evil", "npm r evil", "npm run install evil", "npm view evil", "npm t evil", "npm se evil",
    "npm --loglevel error run evil", "npm --silent uninstall evil",
    "cargo +nightly uninstall evil", "cargo +nightly run evil", "cargo +nightly build", "cargo + install",
    "pip --proxy http://p.test uninstall evil", "pip --proxy http://p.test show evil", "uv --color never run evil.py", "uv -q run evil.py",
    "gem update --system 3.5.0", "gem; i evil", "poetry -q source add evil", "npm --silent run i evil", "cargo -q component add evil",
    "npm --registry i evil",            # npm reads ``i`` as the registry, and ``evil`` as its command
    "cargo +nightly; install evil"])
def test_what_installs_nothing_by_name_still_names_nothing(command):
    assert parse_dependency_installs(command) == []


@pytest.mark.parametrize("command, manager, strict", [
    ("npm ins", "npm", False), ("npm it", "npm", False), ("npm isntal", "npm", False), ("npm --loglevel error install", "npm", False),
    ("npm clean-install", "npm", True), ("npm ic", "npm", True), ("npm cit", "npm", True), ("npm sit", "npm", True),
    *((f"npm {word}", "npm", True) for word in ("install-cl", "install-cle", "install-clea", "isntall-", "isntall-c", "isntall-cl",
                                               "isntall-cle", "isntall-clea")),
    ("npm install-clean", "npm", True), ("npm --loglevel error ci", "npm", True), ("pnpm --reporter silent i", "pnpm", False),
    ("cargo +nightly build", "cargo", False), ("cargo +nightly --color never build", "cargo", False), ("uv --color never sync", "uv", False)])
def test_every_spelling_of_a_lockfile_install_is_one(command, manager, strict):
    [site] = install_sites(command, folder="/work")
    assert (site.manager, site.folder, site.named, site.strict) == (manager, "/work", (), strict)


def test_an_option_in_front_of_the_verb_still_moves_the_folder():
    assert [site.folder for site in install_sites("npm --prefix app ins && npm --loglevel error --prefix web clean-install", folder="/work")] == [
        "/work/app", "/work/web"]
    [site] = install_sites("pip3.12 --proxy http://p.test install -r r.txt", folder="/work")
    assert (site.manager, site.files) == ("pip", ("/work/r.txt",))


def test_a_requirements_file_is_read_after_letters_run_together():
    [site] = install_sites("pip install -qr r.txt", folder="/work")
    assert (site.files, site.named) == (("/work/r.txt",), ())


def test_a_lockfile_verb_that_installs_nothing_is_no_site():
    for command in ("npm test", "npm c get x", "npm cl", "cargo +nightly run", "cargo +nightly", "npm --loglevel error run ci"):
        assert install_sites(command, folder="/work") == [], command
