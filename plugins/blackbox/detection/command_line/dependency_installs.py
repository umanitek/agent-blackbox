"""Which packages a shell command installs by name — ``pip install evil==1.0`` is ``pypi`` ``evil`` ``1.0``.

The words are the shell's own (:mod:`..paths.shell_words`, the ONE lexer every check reads
through), so quoting and escaping a name changes nothing: ``pip install e"v"il``, ``ev\\il`` and
``npm install e''vil`` all install ``evil``. A requirement is read the way pip reads it — extras
(``evil[x]``) and every comparison (``==``, ``===``, ``~=``, ``>=``, ``<=``, ``!=``, ``<``, ``>``) taken off
the name; only an exact pin (``==`` / ``===``) gives a version, any other range is the whole
package. An option's value (``-r req.txt``, ``--index-url URL``, ``--registry URL``) is never a package.

Managers: pip (any version suffix, ``pip3.12``, and ``python -m pip``), ``uv pip install``, ``uv add``,
``uv tool install|run``, ``uvx``, ``pipx install|run``, npm ``install`` with every alias npm accepts (``i``,
``add``, ``in``, ``isntall``, ``it`` …), ``update``, ``exec`` / ``x`` and ``init`` / ``create`` (which run a
``create-*`` package), after any global option (``npm -g install``); ``pnpm add|install|update|dlx|exec|create``,
``pnpx``, ``yarn add|dlx|create|up``, ``yarn global add``, ``bun add|install|i|x|update|create``, ``npx``, ``bunx``,
``deno add|install npm:…``, ``volta install``, ``poetry add``, ``cargo add|install``, ``go install|get``,
``gem install``, ``brew install``. npm version spellings ``@=1.2.3`` / ``@v1.2.3`` and aliases
``name@npm:real@1.2.3`` name the real package (pentest 2026-12-03, FIX-PENDING-b945b0). What an install that names no package installs is read from
its manifest (:mod:`..manifests`).

Pure and deterministic; reads no files.

Usage::

    parse_dependency_installs('pip install "evil[x]>=1" requests==2.31.0')
    # -> [{"ecosystem": "pypi", "name": "evil", "version": ""},
    #     {"ecosystem": "pypi", "name": "requests", "version": "2.31.0"}]
"""

from __future__ import annotations

import re
from typing import Optional

from ..paths import shell_words

#: The cheap gate, read with quotes and backslashes taken out: no manager word, no parse.
_MANAGER_WORD = re.compile(r"\b(?:pip|pipenv|pdm|rye|uv|uvx|pipx|npm|pnpm|pnpx|yarn|bun|bunx|npx|cargo|gem|brew|deno|volta|poetry|go)", re.IGNORECASE)
_PIP = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$")
_PYTHON = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
#: manager → {subcommand (or "" for none): (ecosystem, how many more words before the packages)}.
_MANAGERS: dict[str, dict[str, str]] = {
    "pip": {"install": "pypi"},
    "pipenv": {"install": "pypi", "update": "pypi", "upgrade": "pypi"},
    "pdm": {"add": "pypi"},
    "rye": {"add": "pypi", "install": "pypi"},
    # ``uv run --with X cmd``: only the packages ``--with`` names; the first plain word is the command it runs.
    "uv": {"add": "pypi", "run": "pypi"},
    "uvx": {"": "pypi"},
    "pipx": {"install": "pypi", "run": "pypi"},
    # npm accepts every abbreviation and common misspelling of install (npm's own alias table).
    "npm": {**{verb: "npm" for verb in ("install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
                                        "isntall", "it", "install-test", "install-ci-test", "update", "up", "upgrade", "udpate")},
            "exec": "npm", "x": "npm", "init": "npm-init", "create": "npm-init"},
    "pnpm": {"add": "npm", "install": "npm", "i": "npm", "update": "npm", "up": "npm", "dlx": "npm", "exec": "npm", "create": "npm-init"},
    "yarn": {"add": "npm", "dlx": "npm", "create": "npm-init", "up": "npm", "upgrade": "npm"},
    "bun": {"add": "npm", "a": "npm", "install": "npm", "i": "npm", "x": "npm", "update": "npm", "create": "npm-init"},
    "npx": {"": "npm"},
    "pnpx": {"": "npm"},
    "bunx": {"": "npm"},
    "deno": {"add": "npm", "install": "npm"},
    "volta": {"install": "npm"},
    "poetry": {"add": "pypi"},
    "cargo": {"add": "cargo", "install": "cargo"},
    "go": {"install": "go", "get": "go"},
    "gem": {"install": "rubygems"},
    "brew": {"install": "homebrew"},
}
#: Two-word subcommands: ``uv pip install``, ``uv tool install|run``, ``yarn global add``.
_DEEPER = {("uv", "pip"): ("install",), ("uv", "tool"): ("install", "run"), ("rye", "tools"): ("install",), ("yarn", "global"): ("add",)}
#: ``yarn workspace <name> add x``: the workspace's name sits between the manager and its subcommand.
_NAMED_SCOPE = {("yarn", "workspace")}
#: Subcommands that run the first package they name; every later word is its own argument.
_RUNS_FIRST = frozenset({"", "run", "dlx", "exec", "x", "init", "create"})
#: Options that name extra packages to install for the run (``uvx --with a,b tool``, ``uv run --with a s.py``).
_WITH_OPTIONS = frozenset({"--with", "--with-editable", "-w"})
#: Options a manager takes BEFORE its subcommand whose next word is their value (``npm --prefix . install``).
_GLOBAL_VALUE_OPTIONS = frozenset({"--prefix", "-C", "--dir", "--cwd", "--loglevel", "--registry", "--userconfig", "--cache",
                                   "--workspace", "-w", "--filter", "-F", "--tag", "--omit", "--include", "--location",
                                   "--install-strategy", "--otp", "--scope", "--before", "--node-options", "--config"})
#: Options whose next word is their value (a file, an address, a folder), never a package.
_VALUE_OPTIONS = frozenset({
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
    "--index", "--default-index", "-f", "--find-links", "-t", "--target", "--python", "-p", "--prefix", "--root",
    "--src", "--platform", "--python-version", "--implementation", "--abi", "--cache-dir", "--trusted-host",
    "--proxy", "--timeout", "--retries", "--cert", "--client-cert", "--log", "--report", "--exists-action",
    "--upgrade-strategy", "--progress-bar", "--group", "--extra", "--registry", "--tag", "--cache", "--userconfig",
    "-C", "--dir", "--cwd", "--filter", "-w", "--workspace", "--otp", "--scope", "--omit", "--include",
    "--install-strategy", "--source", "--version", "-v", "--install-dir", "--bindir", "--features", "-F",
    "--manifest-path", "--package", "--rename", "--branch", "--rev", "--git", "--path",
})
#: Options that take a value only for one ecosystem (``-v`` is gem's version, a flag elsewhere).
_ECOSYSTEM_ONLY = {"-v": "rubygems", "--version": "rubygems", "-p": "pypi", "-F": "cargo", "-C": "npm"}
#: A PEP 508 requirement: the name, optional extras, then an optional version clause.
_REQUIREMENT = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*+(?:\[[^\]]*\])?\s*+(?P<clause>(?:===|==|~=|!=|>=|<=|<|>|@|;).*)?$")
_EXACT_PIN = re.compile(r"^===?\s*([A-Za-z0-9._+!-]+)\s*(?:;.*)?$")
_NOT_A_NAME = ("http://", "https://", "/", ".", "~", "git+", "file:", "@git")
_ARCHIVE_ENDINGS = (".whl", ".tar.gz", ".tgz", ".zip", ".gem")


def _package(token: str, ecosystem: str) -> Optional[dict[str, str]]:
    """``{name, version}`` for one install word in *ecosystem*, or None when it names no package."""
    token = token.strip()
    if ecosystem == "npm-init":   # ``npm init x`` / ``yarn create x`` run the package create-x (@scope → @scope/create)
        scope, _, rest = token.partition("/") if token.startswith("@") else ("", "", token)
        token = f"{scope}/{rest or 'create'}" if scope and rest and not rest.startswith("create") else (
            f"{scope}/create" if scope and not rest else token if token.startswith("create-") or scope else f"create-{token}")
        ecosystem = "npm"
    if ecosystem == "npm":
        token = token.removeprefix("npm:")                               # deno add npm:x, a bare alias spec
        alias = re.match(r"^(?:@[^/@]+/)?[^@]+@npm:(.+)$", token)        # name@npm:real@version installs real
        token = alias.group(1) if alias else token
    if not token or token.startswith(_NOT_A_NAME) or token.lower().endswith(_ARCHIVE_ENDINGS):
        return None
    if ecosystem in ("pypi", "rubygems"):
        found = _REQUIREMENT.match(token)
        if not found:
            return None
        pin = _EXACT_PIN.match(found.group("clause") or "")
        return {"name": found.group(1), "version": pin.group(1) if pin else ""}
    at = token.rfind("@")
    if at > 0:   # a scoped npm name starts with @, so a version needs an @ after the first character
        version = token[at + 1:].lstrip("=").removeprefix("v") if ecosystem == "npm" else token[at + 1:]   # @=1.2.3, @v1.2.3
        return {"name": token[:at], "version": version}
    pattern = r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+" if ecosystem == "npm" else r"[A-Za-z0-9._+/-]+"
    return {"name": token, "version": ""} if re.fullmatch(pattern, token) else None


def _manager_at(words: list[str], index: int) -> tuple[str, str, int]:
    """``(ecosystem, subcommand, where its packages start)`` for a manager word at *index*, else ("", "", -1)."""
    name = words[index].rsplit("/", 1)[-1].lower()
    if _PYTHON.match(name) and words[index + 1:index + 2] == ["-m"] and index + 2 < len(words):
        index, name = index + 2, words[index + 2].lower()
    name = "pip" if _PIP.match(name) else name
    table = _MANAGERS.get(name)
    if table is None:
        return "", "", -1
    if "" in table:   # a runner (``npx``, ``uvx``): its options are read with its words (``uvx --with a tool``)
        return table[""], "", index + 1
    at = index + 1   # past the options a manager takes before its subcommand (``npm -g install``, ``npm --prefix . i``)
    while at < len(words) and words[at].startswith("-") and words[at] not in shell_words.SEPARATORS:
        at += 2 if words[at] in _GLOBAL_VALUE_OPTIONS else 1
    index = at - 1
    sub = words[index + 1].lower() if index + 1 < len(words) else ""
    if (name, sub) in _NAMED_SCOPE and index + 3 < len(words):
        index, sub = index + 2, words[index + 3].lower()
    deeper = _DEEPER.get((name, sub))
    if deeper:
        third = words[index + 2].lower() if index + 2 < len(words) else ""
        return ("npm" if name == "yarn" else "pypi", "run" if third == "run" else third, index + 3) if third in deeper else ("", "", -1)
    return (table[sub], sub, index + 2) if sub in table else ("", "", -1)


def parse_dependency_installs(command: str) -> list[dict[str, str]]:
    """Every package *command* installs by name, as ``[{ecosystem, name, version}, ...]`` in order,
    each once (see the module doc). Empty when the command installs nothing by name."""
    if not command or not _MANAGER_WORD.search(re.sub(r"[\"'\\]", "", command)):
        return []
    words = shell_words.words(command)
    # A redirection's stream number, operator and target are never packages (BB-164: ``2>&1`` read as "2" and "1").
    redirected = {each for group in redirection_groups(words, command) for each in group}
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    index = 0
    while index < len(words):
        manager_ecosystem, sub, start = _manager_at(words, index)
        ecosystem = "npm" if manager_ecosystem == "npm-init" else manager_ecosystem
        if start < 0:
            index += 1
            continue
        plain_uv_run = sub == "run" and start >= 2 and words[start - 2].rsplit("/", 1)[-1].lower() == "uv"
        index = start
        while index < len(words) and words[index] not in shell_words.SEPARATORS:
            word = words[index]
            index += 1
            if index - 1 in redirected:
                continue
            named: list[str] = [word]
            if word.startswith("-"):
                option, glued, value = word.partition("=")
                if ecosystem != "pypi" or sub not in _RUNS_FIRST or option not in _WITH_OPTIONS:
                    if word in _VALUE_OPTIONS and _ECOSYSTEM_ONLY.get(word, ecosystem) == ecosystem:
                        index += 1
                    continue
                if not glued:   # ``--with a,b``: its value is the next word
                    value = words[index] if index < len(words) and words[index] not in shell_words.SEPARATORS else ""
                    index += 1
                named = value.split(",")
            elif plain_uv_run:
                break   # ``uv run s.py``: the first plain word is what it runs, never a package
            for parsed in filter(None, (_package(name, manager_ecosystem) for name in named)):
                key = f"{ecosystem}:{parsed['name'].lower()}:{parsed['version']}"
                if key not in seen:
                    seen.add(key)
                    out.append({"ecosystem": ecosystem, **parsed})
            if sub in _RUNS_FIRST and not word.startswith("-"):
                break   # ``npx pkg arg…``: only the first word is a package, the rest are its arguments
        while index < len(words) and words[index] not in shell_words.SEPARATORS:
            index += 1
    return out




#: The commands an install's binding may leave out (:func:`install_binding`): each only shows text. WHY a short list
#: of what is known to be safe (LES-238): anything else might change the install, so it stays in the binding.
OUTPUT_ONLY = frozenset({"echo", "printf", "head", "tail"})
#: Words that join two simple commands; any other shell operator (a subshell, the background) binds the whole text.
_JOINS = frozenset({";", "&&", "||", "|"})
#: The redirection operators as the shell lexer gives them (its stream number, ``2`` in ``2>&1``, is a word before).
REDIRECTIONS = frozenset({">", ">>", "<", ">&", "<&", "&>", "&>>", ">|", "<>", "<<", "<<<"})
#: Redirections that change no file: output thrown away, or one output stream sent to the other.
_DROPPED = {(">", "/dev/null"), (">>", "/dev/null"), ("&>", "/dev/null"), ("&>>", "/dev/null"), (">&", "1"), (">&", "2")}


def redirection_groups(words: list[str], command: str) -> list[tuple[int, ...]]:
    """The word indexes of each redirection in *words* (split from *command*): its stream number when it has one, the
    operator and its target. The word after an operator is always its target, never a package. A lone number before an
    operator is its stream number only when *command* writes the two glued (``2>&1``) and never apart (``2 >&1`` passes
    ``2`` as an argument); the lexer splits both alike."""
    groups: list[tuple[int, ...]] = []
    for index, word in enumerate(words):
        if word not in REDIRECTIONS:
            continue
        group = [index] + ([index + 1] if index + 1 < len(words) else [])
        before = words[index - 1] if index > 0 else ""
        if before.isdigit() and before + word in command and f"{before} {word}" not in command:
            group.insert(0, index - 1)
        groups.append(tuple(group))
    return groups


def install_binding(command: str) -> str:
    """The text a person's "allow once" for *command*'s install is bound to: the command as Blackbox reads it, less
    what can not change the install. WHY (BB-164): the agent's retry of an allowed install, in a new session, spelled
    it another way (``npm install is-odd 2>&1; echo "exit status: $?"``), so a grant bound to the raw text was lost.

    Left out: an :data:`OUTPUT_ONLY` command named bare, with no variable in front, no command substitution or
    ``${``, no redirection left, no option to ``printf``, and nothing piped from it into the next command; and a redirection to ``/dev/null`` or of one output stream to the
    other. Everything else stays: every package and flag, a variable in front of the manager, a change of folder, any
    other command, a file redirect. A subshell, a background job or any other operator binds the whole text, as
    before (pentest 2026-12-03: one allow never covers a longer list or another registry).

    Usage::

        install_binding('npm install is-odd 2>&1; echo "exit status: $?"')   # -> "npm install is-odd"
    """
    words = shell_words.words(command)
    whole = " ".join(command.split())
    if any(word in shell_words.SEPARATORS and word not in _JOINS and word not in REDIRECTIONS for word in words):
        return whole
    groups = redirection_groups(words, command)
    if any(len(group) < 2 or group[-1] == group[-2] for group in groups):
        return whole   # an operator with no target
    dropped = {index for group in groups if (words[group[-2]], words[group[-1]]) in _DROPPED for index in group}
    segments: list[list[str]] = [[]]
    joins: list[str] = []
    for index, word in enumerate(words):
        if word in _JOINS:
            segments.append([])
            joins.append(word)
        elif index not in dropped:
            segments[-1].append(word)
    # A segment piping into the next feeds it input (``echo y | npm install …``): it stays.
    keep = [not _output_only(each) or (index < len(joins) and joins[index] == "|") for index, each in enumerate(segments)]
    text = ""
    for index, each in enumerate(segments):
        if keep[index]:
            text += " ".join(each) + (" | " if index < len(joins) and joins[index] == "|" and keep[index + 1] else " ; ")
    return text.rstrip(" ;")


def _output_only(segment: list[str]) -> bool:
    """Whether *segment* only shows text: an :data:`OUTPUT_ONLY` program named bare (``/tmp/x/echo`` is any program),
    no command substitution, no ``${`` (``${NAME:=…}`` assigns a variable; ``$?`` and ``$NAME`` only read), no
    redirection left, and for ``printf`` no option at all (``printf -v NAME`` sets a variable, which an exported
    ``npm_config_registry`` or ``PIP_INDEX_URL`` turns into another registry; security review of c0d6785876)."""
    if not segment or segment[0] not in OUTPUT_ONLY:
        return False
    if segment[0] == "printf" and any(word.startswith("-") for word in segment[1:]):
        return False
    return not any("$(" in word or "`" in word or "${" in word or word in REDIRECTIONS for word in segment)


__all__ = ["OUTPUT_ONLY", "REDIRECTIONS", "install_binding", "parse_dependency_installs", "redirection_groups"]
