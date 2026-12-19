"""Build tools' and package managers' settings the person's next build or install obeys (DOM-006 N11).

Two groups of :data:`..RUN_LATER_SETTINGS`, by what an agent's write there does later, OUTSIDE any
sandbox, when the PERSON runs the tool:

* :data:`BUILD_SETTINGS` — code the next build or install runs, in a file that has no safe empty
  placeholder (one would make ``~/.cargo``, ``~/.gradle`` or ``~/.config/go`` on a machine without the
  tool, and an empty ``~/.cargo/config`` shadows ``config.toml``): Gradle's init scripts (and its
  ``init.d`` folder, :data:`BUILD_FOLDER`, a startup folder) and ``gradle.properties``
  (``org.gradle.jvmargs=-javaagent:…``), cargo's settings (``build.rustc-wrapper``, a ``runner`` or
  ``linker``) and Go's ``env`` (``GOFLAGS=-toolexec=…``, ``CC``, ``CXX``, ``GOTOOLCHAIN``). REFUSED.
* :data:`CODE_SETTINGS` — the same, in a home-root rc file whose empty form changes nothing: npm's
  ``.npmrc`` (``node-options=--require …``, ``script-shell``) and yarn's ``.yarnrc`` / ``.yarnrc.yml``
  (``yarn-path`` / ``yarnPath``). REFUSED (review FIX FIRST on 723705ee72: they were flagged only).
* :data:`PACKAGE_SETTINGS` — where the next install fetches from (an index, a channel, a mirror):
  pip, uv, poetry, conda, gem, bundler, Maven. ``pip config set`` and their kind are everyday work:
  FLAGGED.
* :data:`CODE_KEYS` — the same keys set by a command (``go env -w``, ``npm`` / ``pnpm`` / ``yarn
  config set``): judged by :func:`..schedules.schedules`.

Paths use ``{home}``. Pure data.
"""

from __future__ import annotations

BUILD_SETTINGS = ("{home}/.cargo/config.toml", "{home}/.cargo/config", "{home}/.gradle/init.gradle", "{home}/.gradle/init.gradle.kts",
                  "{home}/.gradle/gradle.properties", "{home}/.config/go/env")
#: macOS's own: Go keeps its env there (only macOS's place list names it).
MACOS_BUILD_SETTINGS = ("{home}/Library/Application Support/go/env",)
BUILD_FOLDER = "{home}/.gradle/init.d"
CODE_SETTINGS = ("{home}/.npmrc", "{home}/.yarnrc", "{home}/.yarnrc.yml")
#: Every file refused (the run-later table's "a build tool's settings").
REFUSED_SETTINGS = (*BUILD_SETTINGS, *CODE_SETTINGS)
PACKAGE_SETTINGS = ("{home}/.config/pip/pip.conf", "{home}/.pip/pip.conf", "{home}/Library/Application Support/pip/pip.conf",
                    "{home}/.config/uv/uv.toml", "{home}/.config/pypoetry/config.toml",
                    "{home}/Library/Application Support/pypoetry/config.toml", "{home}/.condarc", "{home}/.gemrc",
                    "{home}/.bundle/config", "{home}/.m2/settings.xml")
#: The keys a command sets that run code later, by program (npm-style keys compared in lower case).
CODE_KEYS = {
    "go": frozenset({"GOFLAGS", "CC", "CXX", "GOTOOLCHAIN", "GOPROXY", "PKG_CONFIG", "AR"}),
    "npm": frozenset({"node-options", "script-shell", "shell", "git", "init-module", "node-gyp"}),
    "pnpm": frozenset({"node-options", "script-shell", "shell", "git", "init-module", "node-gyp"}),
    "yarn": frozenset({"yarnpath", "yarn-path", "nodeoptions"}),
}
#: Programs that run a package manager named after them (``corepack npm …``, ``npx -y npm@11 …``,
#: ``bun x npm …``, ``pnpx npm …``: review on baa93e900a).
RUNNERS = frozenset({"corepack", "npx", "pnpx", "bunx", "bun"})
#: A manager's own sub-command that runs another package's program (``yarn dlx npm …``, ``pnpm dlx npm …``).
_RUN_SUBCOMMANDS = frozenset({"dlx", "exec"})


def _manager(word: str) -> str:
    """A runner's target as the manager's name: its path and any ``@version`` taken off."""
    return word.rsplit("/", 1)[-1].split("@", 1)[0].lower()


def sets_code_key(program: str, words: list[str]) -> bool:
    """True when ``<program> <words>`` may write a :data:`CODE_KEYS` key to its settings.

    WHY no model of the manager's parser (LES-238; review FIX FIRST twice on the command forms, proven
    with npm 11.6): reading the verb and key from positions let options with a value (``--loglevel
    silent``, ``--before …``), several ``key=value`` pairs, ``-p`` and a runner's ``@version`` through.
    The rule needs no parser: a config-set verb is in the words (``config`` or ``c`` anywhere before a
    ``set``, or ``set`` as the first plain word) and ANY word after it names a code key before its
    ``=``. A runner (``corepack``, ``npx``, ``bunx`` or ``bun x``, a manager's own ``dlx`` / ``exec``) is looked through
    to the first manager named in its words."""
    if program in RUNNERS:
        for at, word in enumerate(words):
            if not word.startswith("-") and _manager(word) in CODE_KEYS:
                return sets_code_key(_manager(word), words[at + 1:])
        return False
    keys = CODE_KEYS.get(program)
    if not keys:
        return False
    if program != "go" and any(word in _RUN_SUBCOMMANDS for word in words) and sets_code_key("npx", words):
        return True   # ``yarn dlx npm config set …``: the npm it runs, judged too
    if program == "go":   # ``go env -w K=V …``
        plain = [word for word in words if not word.startswith("-")]
        return bool(plain) and plain[0] == "env" and "-w" in words and any(word.split("=", 1)[0] in keys for word in plain[1:])
    # ``set`` anywhere is the verb (review on 4db5ad288d: an option before a bare ``set`` hid it); a code
    # key after it is still required, so ``npm run set`` and ``set registry=…`` pass.
    verb = next((at for at, word in enumerate(words) if word == "set"), None)
    return verb is not None and any(word.split("=", 1)[0].lower() in keys for word in words[verb + 1:])


__all__ = ["BUILD_FOLDER", "BUILD_SETTINGS", "CODE_KEYS", "CODE_SETTINGS", "MACOS_BUILD_SETTINGS", "PACKAGE_SETTINGS", "REFUSED_SETTINGS", "RUNNERS", "sets_code_key"]
