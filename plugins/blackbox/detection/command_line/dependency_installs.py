"""Which packages a shell command installs by name — ``pip install evil==1.0`` is ``pypi`` ``evil`` ``1.0``.

The words are the shell's own (:mod:`..paths.shell_words`, the ONE lexer every check reads
through), so quoting and escaping a name changes nothing: ``pip install e"v"il``, ``ev\\il`` and
``npm install e''vil`` all install ``evil``. A requirement is read the way pip reads it — extras
(``evil[x]``) and every comparison (``==``, ``===``, ``~=``, ``>=``, ``<=``, ``!=``, ``<``, ``>``) taken off
the name; only an exact pin (``==`` / ``===``) gives a version, any other range is the whole
package. An option's value (``-r req.txt``, ``--index-url URL``, ``--registry URL``) is never a package.

Managers: pip (any version suffix, ``pip3.12``, and ``python -m pip``), ``uv pip install``, ``uv add``,
``uv tool install|run``, ``uvx``, ``pipx install|run``, npm ``install`` with every alias npm accepts (``i``,
``add``, ``in``, ``isntall``, ``it`` …), ``update``, ``link``, ``exec`` / ``x`` and ``init`` / ``create`` (which run a
``create-*`` package), after any global option (``npm -g install``); ``pnpm add|install|update|dlx|exec|create``,
``pnpx``, ``yarn add|dlx|create|up``, ``yarn global add``, ``bun add|install|i|x|update|create``, ``npx``, ``bunx``,
``deno add|install npm:…``, ``volta install``, ``poetry add``, ``cargo add|install`` (after a
``+toolchain`` too), ``go install|get``, ``gem install|update|exec`` in any shortening, ``brew install``. gem's and
cargo's version option (``-v X``, ``--version X``) is the version of the packages named. How a manager, its
options and its verb may be spelled: :mod:`....kernel.threat_ids.manager_spellings`. npm version spellings ``@=1.2.3`` / ``@v1.2.3`` and aliases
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
from typing import Container, Iterator, NamedTuple, Optional

from ...kernel import threat_ids
from ..paths import shell_words

#: The cheap gate, read with quotes and backslashes taken out: no manager word, no parse.
_MANAGER_WORD = re.compile(r"\b(?:pip|pipenv|pdm|rye|uv|uvx|pipx|npm|pnpm|pnpx|yarn|bun|bunx|npx|cargo|gem|brew|deno|volta|poetry|go)", re.IGNORECASE)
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
    # npm and gem by their full names: every shortening and misspelling they take is ``manager_spellings.verb``'s.
    # ``npm link x`` installs x when this machine has none.
    "npm": {**dict.fromkeys(("install", "install-test", "install-ci-test", "update", "link", "exec"), "npm"), "init": "npm-init"},
    "pnpm": {"add": "npm", "install": "npm", "i": "npm", "update": "npm", "up": "npm", "upgrade": "npm", "dlx": "npm", "exec": "npm", "create": "npm-init"},
    "yarn": {"add": "npm", "dlx": "npm", "create": "npm-init", "up": "npm", "upgrade": "npm"},
    "bun": {"add": "npm", "a": "npm", "install": "npm", "i": "npm", "x": "npm", "update": "npm", "create": "npm-init"},
    "npx": {"": "npm"},
    "pnpx": {"": "npm"},
    "bunx": {"": "npm"},
    "deno": {"add": "npm", "install": "npm", "i": "npm"},
    "volta": {"install": "npm"},
    "poetry": {"add": "pypi"},
    "cargo": {"add": "cargo", "install": "cargo"},
    "go": {"install": "go", "get": "go"},
    "gem": {"install": "rubygems", "update": "rubygems", "exec": "rubygems"},
    "brew": {"install": "homebrew"},
}
#: Two-word subcommands: ``uv pip install``, ``uv tool install|run``, ``yarn global add``.
_DEEPER = {("uv", "pip"): ("install",), ("uv", "tool"): ("install", "run"), ("rye", "tools"): ("install",), ("yarn", "global"): ("add",)}
#: ``yarn workspace <name> add x``: the workspace's name sits between the manager and its subcommand.
_NAMED_SCOPE = {("yarn", "workspace")}
#: Subcommands that run the first package they name; every later word is its own argument.
_RUNS_FIRST = frozenset({"", "run", "tool run", "dlx", "exec", "x", "init", "create"})
#: Options that name extra packages to install for the run (``uvx --with a,b tool``, ``uv run --with a s.py``).
_WITH_OPTIONS = frozenset({"--with", "--with-editable", "-w"})
#: A PEP 508 requirement: the name, optional extras, then an optional version clause.
_REQUIREMENT = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*+(?:\[[^\]]*\])?\s*+(?P<clause>(?:===|==|~=|!=|>=|<=|<|>|@|;).*)?$")
_EXACT_PIN = re.compile(r"^===?\s*([A-Za-z0-9._+!-]+)\s*(?:;.*)?$")
#: One exact version as gem and cargo write it (``1.0.4``, ``= 1.0.4``); a range is none.
_EXACT_VERSION = re.compile(r"^=?\s*v?(\d[A-Za-z0-9._+-]*)$")
#: gem's ``-v``, alone or after flags run together with it (``-Nv 1.0``).
_GEM_VERSION_LETTERS = re.compile(r"^-[NfwElrbVqu]*v(.*)$")
_NOT_A_NAME = ("http://", "https://", "/", ".", "~", "git+", "file:", "@git")
_ARCHIVE_ENDINGS = (".whl", ".tar.gz", ".tgz", ".zip", ".gem")


def _exact(version: str) -> str:
    """The one version *version* names, or "" for a range or nothing (what it brings can not be told)."""
    found = _EXACT_VERSION.match(version.strip())
    return found.group(1) if found else ""


def _version_option(word: str, ecosystem: str) -> Optional[tuple[str, bool]]:
    """``(the value glued to it, whether the next word is its value)`` when *word* is the option that gives the version
    of the packages an install names, else None: gem's ``-v X``, ``-vX``, ``--version X``, cargo's ``--version X`` and
    ``--vers X`` (gem takes that shortening too). Elsewhere ``-v`` and ``--version`` are flags."""
    if ecosystem not in ("rubygems", "cargo"):
        return None
    option, glued, value = word.partition("=")
    if len(option) >= len("--vers") and "--version".startswith(option):
        return value, not glued
    letters = _GEM_VERSION_LETTERS.match(word) if ecosystem == "rubygems" else None
    return (letters.group(1), not letters.group(1)) if letters else None


def _version_given(words: list[str], start: int, ecosystem: str) -> str:
    """The exact version an option of the install whose words begin at *start* gives its packages, before or after
    their names; "" when none does. The last one counts, as the managers read it."""
    given = ""
    for index in range(start, len(words)):
        if words[index] in shell_words.SEPARATORS or words[index] == "--":
            break
        option = _version_option(words[index], ecosystem)
        if option:
            given = _exact(words[index + 1] if option[1] and index + 1 < len(words) else option[0])
    return given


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
    if ecosystem == "rubygems" and ":" in token:   # gem install name:1.2.3
        name, _, version = token.partition(":")
        return {"name": name, "version": _exact(version)} if _REQUIREMENT.match(name) else None
    if ecosystem in ("pypi", "rubygems"):
        found = _REQUIREMENT.match(token)
        if not found:
            return None
        pin = _EXACT_PIN.match(found.group("clause") or "")
        return {"name": found.group(1), "version": pin.group(1) if pin else ""}
    at = token.rfind("@")
    if at > 0:   # a scoped npm name starts with @, so a version needs an @ after the first character
        version = token[at + 1:].lstrip("=").removeprefix("v") if ecosystem == "npm" else token[at + 1:]   # @=1.2.3, @v1.2.3
        if ecosystem == "cargo":   # cargo add name@=1.2.3
            version = _exact(version) or version
        return {"name": token[:at], "version": version}
    pattern = r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+" if ecosystem == "npm" else r"[A-Za-z0-9._+/-]+"
    return {"name": token, "version": ""} if re.fullmatch(pattern, token) else None


class _Install(NamedTuple):
    """One install in a command's words: the manager, the ecosystem of its packages (``npm-init``: npm's create-…), the
    subcommand by its full name ("" for a runner), the manager's first verb (``pip`` of ``uv pip install``), where the words
    before it began, and where its own words begin."""

    manager: str
    ecosystem: str
    sub: str
    command: str
    before: int
    start: int

    @property
    def runs(self) -> bool:
        """It runs the first package it names; every later word is that one's own argument."""
        return self.sub in _RUNS_FIRST


def _manager_at(words: list[str], index: int) -> Optional[_Install]:
    """The install a manager word at *index* begins, or None; how it may be spelled:
    :mod:`....kernel.threat_ids.manager_spellings`."""
    name = threat_ids.manager_spellings.program(words[index])
    if _PYTHON.match(name) and words[index + 1:index + 2] == ["-m"] and index + 2 < len(words):
        index, name = index + 2, threat_ids.manager_spellings.program(words[index + 2])
    table = _MANAGERS.get(name)
    if table is None:
        return None
    before = index + 1
    if "" in table:   # a runner (``npx``, ``uvx``): its options are read with its words (``uvx --with a tool``)
        return _Install(name, table[""], "", "", before, before)

    def verb_from(start: int, verbs: Container[str]) -> tuple[int, str]:
        at = threat_ids.manager_spellings.verb_at(name, words, start, verbs)
        return at, threat_ids.manager_spellings.verb(name, words[at]) if at < len(words) else ""

    at, sub = verb_from(before, {*table, *(second for first, second in (*_DEEPER, *_NAMED_SCOPE) if first == name)})
    if (name, sub) in _NAMED_SCOPE:
        at, sub = verb_from(at + 2, table)
    deeper = _DEEPER.get((name, sub))
    if deeper:
        at, third = verb_from(at + 1, deeper)
        return _Install(name, "npm" if name == "yarn" else "pypi", f"tool {third}" if sub == "tool" and third == "run" else third,
                        sub, before, at + 1) if third in deeper else None
    return _Install(name, table[sub], sub, sub, before, at + 1) if sub in table else None


def _names(words: list[str], install: _Install, end: int, redirected: set[int]) -> Iterator[str]:
    """Each word of *install* (its words end at *end*) that names a package, options and their values told apart."""
    spelled = threat_ids.manager_spellings
    packaged = False   # an option named the package a runner runs: the first plain word is then its command
    # The options before the verb name no package, but for a runner's ``--package`` (``npm --package x exec -- cmd``).
    places = [*range(install.before, install.start - 1), *range(install.start, end)] if install.runs else range(install.start, end)
    skip = False
    for at, following in zip(places, [*places[1:], None]):
        word = words[at]
        if skip or at in redirected:
            skip = False
            continue
        if not word.startswith("-"):
            if at < install.start:   # an unknown option's value, a toolchain
                continue
            if install.runs and (packaged or (install.manager, install.sub) == ("uv", "run")):
                return   # ``uv run s.py``, ``npx -p x cmd``: what it runs, never a package
            yield word
            if install.runs:
                return   # ``npx pkg arg…``: the rest are its arguments
            continue
        option, glued, value = word.partition("=")
        package = install.runs and spelled.names_package(install.manager, option)
        extra = install.runs and install.ecosystem == "pypi" and option in _WITH_OPTIONS
        if not package and not extra:
            version = _version_option(word, install.ecosystem)
            skip = version[1] if version else spelled.takes_value(install.manager, word, install.command)
            continue
        if not glued:
            value, skip = words[following] if following is not None else "", True
        packaged = packaged or package
        yield from value.split(",") if extra else [value]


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
        install = _manager_at(words, index)
        if install is None:
            index += 1
            continue
        end = next((at for at in range(install.start, len(words)) if words[at] in shell_words.SEPARATORS), len(words))
        ecosystem = "npm" if install.ecosystem == "npm-init" else install.ecosystem
        given = _version_given(words, install.start, ecosystem)
        for parsed in filter(None, (_package(name, install.ecosystem) for name in _names(words, install, end, redirected))):
            parsed["version"] = parsed["version"] or given
            key = f"{ecosystem}:{parsed['name'].lower()}:{parsed['version']}"
            if key not in seen:
                seen.add(key)
                out.append({"ecosystem": ecosystem, **parsed})
        index = max(end, index + 1)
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
