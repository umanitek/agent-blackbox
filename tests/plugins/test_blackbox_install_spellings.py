"""Every way an agent names a package install reaches the threat-graph check (FIX-PENDING-b945b0, pentest 2026-12-03).

Verdict fuzzing: 97 of 226 install spellings of a graph-listed package were allowed in Block mode —
npm's global options before the subcommand, its install aliases (``it``, ``isntall``…), ``exec`` /
``x`` / ``update``, other managers (``pnpm install|exec``, ``pnpx``, ``bun x``, ``deno add npm:``, ``volta``),
version spellings (``@=1.11.21``, ``@v1.11.21``) and aliases (``name@npm:real@ver``) were not parsed.
"""

from __future__ import annotations

from plugins.blackbox import detection
from plugins.blackbox.detection.command_line.dependency_installs import parse_dependency_installs
from plugins.blackbox.ruleset import Ruleset

LISTED = "npm:easy-day-js@1.11.21"
SPELLINGS = ("npm -g install easy-day-js@1.11.21", "npm --prefix . install easy-day-js@1.11.21", "npm exec easy-day-js@1.11.21",
             "npm x easy-day-js@1.11.21", "npm it easy-day-js@1.11.21", "npm isntall easy-day-js@1.11.21",
             "npm update easy-day-js@1.11.21", "pnpm install easy-day-js@1.11.21", "pnpm exec easy-day-js@1.11.21",
             "pnpx easy-day-js@1.11.21", "bun x easy-day-js@1.11.21", "deno add npm:easy-day-js@1.11.21",
             "volta install easy-day-js@1.11.21", "npm install easy-day-js@=1.11.21", "npm install easy-day-js@v1.11.21",
             "npm install day@npm:easy-day-js@1.11.21")


def test_every_install_spelling_of_a_listed_package_is_found():
    rules = Ruleset()
    rules.dependency = {LISTED: {"identifier": "dep:npm:easy-day-js@1.11.21", "severity": "critical", "kind": "malware",
                                 "name": "listed", "source": "public"}}
    for command in SPELLINGS:
        found = detection.detect_dependency("terminal", {"command": command}, rules)
        assert [f.identifier for f in found] == ["dep:npm:easy-day-js@1.11.21"], command


def test_scaffolders_run_their_create_package_and_ordinary_commands_install_nothing():
    assert parse_dependency_installs("npm init vite") == [{"ecosystem": "npm", "name": "create-vite", "version": ""}]
    assert parse_dependency_installs("yarn create next-app")[0]["name"] == "create-next-app"
    assert parse_dependency_installs("poetry add evil==1.0") == [{"ecosystem": "pypi", "name": "evil", "version": "1.0"}]
    for command in ("npm run build", "npm ci", "npm test", "go build ./...", "npm install", "echo going to install"):
        assert parse_dependency_installs(command) == [], command


def test_pipenv_pdm_and_packages_named_by_with_are_read():
    """Pentest 2026-12-03 (E13): ``pipenv install x`` and ``uv run --with x s.py`` installed a package
    whose name never reached the threat-graph check; ``uvx --with x tool`` lost the tool."""
    from plugins.blackbox.detection.command_line.dependency_installs import parse_dependency_installs as parse

    def names(command):
        return [(p["ecosystem"], p["name"]) for p in parse(command)]

    assert names("pipenv install evilpkg") == [("pypi", "evilpkg")]
    assert names("pdm add evilpkg==1.0") == [("pypi", "evilpkg")]
    assert names("uv run --with evilpkg python s.py") == [("pypi", "evilpkg")]
    assert names("uv run --with=a,b --with c s.py") == [("pypi", "a"), ("pypi", "b"), ("pypi", "c")]
    assert names("uvx --with evilpkg ruff check") == [("pypi", "evilpkg"), ("pypi", "ruff")]
    assert names("uv run pytest -q") == [] and names("uv run s.py --with x") == []
    # Security review 2026-12-04 (P4): rye, another PyPI manager, was not read.
    assert names("rye add evilpkg") == [("pypi", "evilpkg")] and names("rye install evilpkg") == [("pypi", "evilpkg")]
    assert names("rye tools install evilpkg") == [("pypi", "evilpkg")] and names("rye sync") == [] and names("rye run pytest") == []


def test_a_valued_option_before_the_subcommand_and_scoped_adds_are_read():
    """Re-review 2026-12-03 (R5): ``npm --tag beta install x`` (a valued option not in the list took
    the subcommand's place), ``pnpm -F app add x``, ``yarn workspace app add x`` and ``bun a x``
    installed a package whose name was never read."""
    from plugins.blackbox.detection.command_line.dependency_installs import parse_dependency_installs as parse
    for command in ("npm --tag beta install evilpkg", "npm --omit dev install evilpkg", "npm --location global install evilpkg",
                    "npm --install-strategy nested i evilpkg", "pnpm -F app add evilpkg", "yarn workspace app add evilpkg",
                    "bun a evilpkg"):
        assert [(p["ecosystem"], p["name"]) for p in parse(command)] == [("npm", "evilpkg")], command
    assert parse("yarn workspace app run build") == [] and parse("npm --loglevel silent test") == []
