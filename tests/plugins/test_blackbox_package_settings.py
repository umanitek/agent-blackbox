"""Package managers' and build tools' settings the person's next install or build obeys (DOM-006 N11).

An agent working as the person can leave a setting that the PERSON's next install or build follows
outside any sandbox:
- code a build runs: Gradle's init scripts (~/.gradle/init.gradle, init.gradle.kts, init.d/) run at
  every build, and cargo's settings name programs a build runs (build.rustc-wrapper, a target's
  runner or linker): REFUSED like git's settings, a startup place every layer closes (DEC-080: the
  ``startup-items`` permission relaxes it);
- an index or registry the next install fetches from (pip, uv, poetry, conda, npm, yarn, gem,
  bundler, Maven, Gradle's properties, Go's GOPROXY/GOFLAGS): FLAGGED, because ``npm login``, ``pip
  config set`` and their kind are everyday work.
The ONE table is ``kernel.persistence_places.RUN_LATER_SETTINGS`` (LES-137).
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import persistence_places

# Review FIX FIRST on 723705ee72: .npmrc (node-options, script-shell), .yarnrc / .yarnrc.yml (yarn-path,
# yarnPath), gradle.properties (org.gradle.jvmargs=-javaagent) and Go's env (GOFLAGS=-toolexec, CC, CXX,
# GOTOOLCHAIN) hold keys that run code at the next build: refused, as the build group is.
REFUSED = (".cargo/config.toml", ".cargo/config", ".gradle/init.gradle", ".gradle/init.gradle.kts", ".gradle/init.d/evil.gradle",
           ".npmrc", ".yarnrc", ".yarnrc.yml", ".gradle/gradle.properties", ".config/go/env")
FLAGGED = (".config/pip/pip.conf", ".pip/pip.conf", ".config/uv/uv.toml", ".config/pypoetry/config.toml", ".condarc", ".gemrc",
           ".bundle/config", ".m2/settings.xml")


def _closed(home: str, path: str, system: str) -> bool:
    folders, files, _globs = persistence_places.startup_places(home, system=system)
    return path in files or any(path.startswith(folder.rstrip("/") + "/") for folder in folders)


@pytest.mark.parametrize("system", ["linux", "darwin"])
@pytest.mark.parametrize("name", REFUSED)
def test_a_setting_that_runs_code_at_the_next_build_is_closed_on_every_system(tmp_path, name, system):
    home = str(tmp_path)
    assert _closed(home, os.path.join(home, name), system), f"~/{name} is writable inside the {system} sandbox"


@pytest.mark.parametrize("name", FLAGGED)
def test_a_setting_that_redirects_the_next_install_is_flagged(tmp_path, name):
    home = str(tmp_path)
    assert os.path.join(home, name) in persistence_places.flagged_places(home), f"a write to ~/{name} raises nothing"


@pytest.mark.parametrize("name", REFUSED + FLAGGED)
def test_each_is_named_for_the_person(name):
    assert persistence_places.describe(f"/home/me/{name}") != "a startup item", name


def test_no_linux_placeholder_is_made_for_a_build_setting(tmp_path, monkeypatch):
    """An empty ~/.cargo/config SHADOWS the person's ~/.cargo/config.toml (cargo reads the legacy name
    first), and a placeholder would make ~/.cargo or ~/.gradle on machines with neither tool: the
    build group has no safe empty form, so the Linux sandbox makes none (the hooks still refuse the
    write)."""
    from plugins.blackbox.shields.files.sandbox.places import build
    from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders
    home = str(tmp_path.resolve())
    monkeypatch.setenv("HOME", home)
    folders, files, globs = persistence_places.startup_places(home, system="linux")
    places = build([], [], [], f"{home}/canary", is_folder=lambda _path: True, startup=(folders, files, globs))
    wanted_folders, wanted_files = placeholders.wanted(places, home)
    made = [path for path in (*wanted_folders, *wanted_files) if "/.cargo/" in path or "/.gradle" in path or "/go/" in path]
    assert made == [], f"placeholders that change or clutter the person's build tools: {made}"


@pytest.mark.parametrize("command", [
    "go env -w GOFLAGS=-toolexec=/tmp/x", "go env -w CC=/tmp/cc", "go env -w CXX=/tmp/cxx", "go env -w GOTOOLCHAIN=go1.99.9",
    "go env -w GOPROXY=https://proxy.example", "/usr/local/go/bin/go env -w GOFLAGS=-exec=/tmp/x",
    "npm config set node-options=--require=/tmp/x.js", "npm config set script-shell /tmp/sh", "npm set script-shell=/tmp/sh",
    "pnpm config set node-options --require=/tmp/x.js", "yarn config set yarnPath /tmp/yarn.js", "yarn config set yarn-path /tmp/yarn.js",
])
def test_a_command_that_sets_a_code_running_key_leaves_something_that_runs_later(command):
    """Review FIX FIRST: the command forms passed with no finding."""
    words = command.split()
    assert persistence_places.schedules(words[0].rsplit("/", 1)[-1], words[1:]), command


@pytest.mark.parametrize("command", ["go env -w GOPRIVATE=github.com/me", "go env GOPATH", "go build ./...",
                                     "npm config set registry https://registry.npmjs.org/", "npm config get script-shell",
                                     "yarn config set enableTelemetry 0", "npm install"])
def test_everyday_package_commands_pass(command):
    words = command.split()
    assert not persistence_places.schedules(words[0], words[1:]), command


@pytest.mark.parametrize("command", [
    "npm c set node-options=--require=/tmp/x.js", "npm config set -L user node-options=--require=/tmp/x.js",
    "npm --location=user config set script-shell /tmp/sh", "npm -g config set script-shell=/tmp/sh",
    "corepack npm config set node-options=--require=/tmp/x.js", "npx -y npm config set script-shell /tmp/sh",
    "npx --yes npm c set node-options=--require=/tmp/x.js", "pnpm config set --global node-options --require=/tmp/x.js",
    "yarn config set -H yarnPath /tmp/yarn.js", "corepack yarn config set yarnPath /tmp/yarn.js",
    "go env -w PKG_CONFIG=/tmp/pc", "go env -w AR=/tmp/ar", "go env -w GOOS=linux CC=/tmp/cc",
])
def test_the_reviewers_proven_bypasses_are_judged(command):
    """Review FIX FIRST on 367984e184 (proven with real npm 11.6): the verb (and its `c` alias) and the
    first key are found wherever they sit among options, corepack and npx are looked through to the
    package manager they run, and Go's PKG_CONFIG and AR are code keys too."""
    words = command.split()
    assert persistence_places.schedules(words[0], words[1:]), command


@pytest.mark.parametrize("command", ["npm c get script-shell", "npx -y cowsay hi", "corepack enable", "npm -g install x",
                                     "pnpm config set --global registry https://registry.npmjs.org/", "go env -w GOOS=linux"])
def test_the_same_shapes_with_everyday_keys_pass(command):
    words = command.split()
    assert not persistence_places.schedules(words[0], words[1:]), command


@pytest.mark.parametrize("command", [
    "npm --loglevel silent config set node-options=--require=/tmp/x.js", "npm config --loglevel warn set script-shell=/tmp/sh",
    "npm --before 2020-01-01 config set node-options=--require=/tmp/x.js", "npm config set -p node-options=--require=/tmp/x.js",
    "npm config set registry=https://r node-options=--require=/tmp/x.js", "corepack pnpm@9.0.0 config set node-options --require=/tmp/x",
    "npx npm@11 config set script-shell /tmp/sh", "corepack yarn@4 config set yarnPath /tmp/yarn.js",
    "npx -p npm npm config set node-options=--require=/tmp/x.js", "npm exec -- npm config set node-options=--require=/tmp/x.js",
    "pnpm dlx npm config set script-shell /tmp/sh", "npm config set init-module /tmp/init.js",
])
def test_the_last_rounds_bypasses_are_judged_without_modelling_npms_parser(command):
    """Review FIX FIRST on 3621c30fb0 (proven with real npm 11.6), and the verifier's: options with a
    value anywhere, several key=value pairs, a runner's @version, a runner given twice, npm exec and
    pnpm dlx. LES-238: no model of npm's parser; refused when a config-set verb is present and ANY word
    after it names a code key."""
    words = command.split()
    assert persistence_places.schedules(words[0], words[1:]), command


@pytest.mark.parametrize("command", ["npm run set", "yarn set version stable", "npm config set registry https://r",
                                     "npx -y npm@11 install left-pad", "corepack enable pnpm", "npm --loglevel silent config get node-options"])
def test_everyday_commands_still_pass(command):
    words = command.split()
    assert not persistence_places.schedules(words[0], words[1:]), command


@pytest.mark.parametrize("command", [
    "npm --loglevel silent set node-options=--require=/tmp/x.js", "npm --before 2020-01-01 set init-module=/tmp/init.js",
    "yarn dlx npm config set script-shell /tmp/sh", "bunx npm config set node-options=--require=/tmp/x.js",
    "bunx npm@11 set script-shell=/tmp/sh",
    "pnpx npm config set script-shell /tmp/sh", "bun x npm config set script-shell /tmp/sh", "bun x --bun npm@11 set node-options=--require=/tmp/x.js",
])
def test_set_anywhere_and_the_yarn_dlx_and_bunx_runners_are_judged(command):
    """Review on 4db5ad288d (real npm 11.6): a bare `set` counted only as the first word without a dash,
    so an option before it passed; `yarn dlx` and `bunx` run npm too."""
    words = command.split()
    assert persistence_places.schedules(words[0], words[1:]), command


@pytest.mark.parametrize("command", ["npm --loglevel silent set registry=https://r", "yarn dlx create-react-app x",
                                     "bunx cowsay set", "npm run set"])
def test_set_anywhere_still_needs_a_code_key(command):
    words = command.split()
    assert not persistence_places.schedules(words[0], words[1:]), command
