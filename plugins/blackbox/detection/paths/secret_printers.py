"""Programs that PRINT a secret without naming its file: a developer token, the person's shell history.

Split out of :mod:`.keychain` (which composes them into its finding) when that file passed 400 lines. The files
themselves are refused by path (``kernel.protected_defaults.DEV_CREDENTIALS`` / ``SHELL_HISTORY``); git, gh,
atuin, mcfly and the shells read them themselves, so the verbs that print one are judged here:

* ``git credential fill|approve``, every credential helper's ``get``, ``gh auth token``, ``gh auth status -t``;
* atuin's and mcfly's history verbs, an interactive shell's ``history`` / ``fc -l``, ``fc -R`` / ``history -r``,
  ``HISTFILE=`` naming a listed history file, any program given ``$HISTFILE``.

Usage::

    _prints_dev_token("gh auth token")      # -> "gh auth token"
    _prints_history("zsh -ic 'history'")    # -> "an interactive shell's history"
"""

from __future__ import annotations

import fnmatch
import os
import re

from ..command_line.program_runs import is_program, program_runs
from ...kernel import path_spelling
from ...kernel.protected_defaults import SHELL_HISTORY


def _short_flags(options: list[str]) -> set[str]:
    """The single-letter flags among *options* (``-dw`` gives d and w)."""
    return {letter for option in options if option.startswith("-") and not option.startswith("--") for letter in option[1:]}


#: ``git credential <verb>`` verbs that print or hand over a stored token. Every credential helper — git's
#: ``credential-<name>`` subcommand or its ``git-credential-<name>`` program, osxkeychain, manager, libsecret,
#: wincred, store, cache or the person's own — prints the stored password on ``get``: judged by that PATTERN,
#: never a list of helpers (review of 510163aa53).
_GIT_CREDENTIAL_PRINTS = frozenset({"fill", "approve"})
_HELPER_PREFIX = "credential-"
#: ``git``'s own options that take a value (``git -C dir credential fill``).
_GIT_VALUED = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"})
DEV_TOKEN_CATEGORY = "developer-tokens"


def _plain(arguments: list[str], valued: frozenset[str] = frozenset()) -> list[str]:
    """*arguments* without options (and the values of *valued* ones)."""
    kept, skip = [], False
    for word in arguments:
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = word in valued
        else:
            kept.append(word)
    return kept


#: The person's shell history printed by a tool (the review of d7848bb70a): the history files are refused by path
#: (``protected_defaults.SHELL_HISTORY``); these read them without naming one.
HISTORY_CATEGORY = "shell-history"
_HISTORY_TOOLS = {"atuin": frozenset({"history", "search", "stats"}), "mcfly": frozenset({"search", "dump"})}
_SHELLS = frozenset({"bash", "zsh", "sh", "ksh", "fish", "dash"})
_HISTFILE = ("$HISTFILE", "${HISTFILE}")
#: Programs that print or set their words, never read a file they name (``echo $HISTFILE`` shows the name only).
_PRINTS_ITS_WORDS = frozenset({"echo", "printf", "export", "set", "unset", "declare", "typeset", "local"})


#: ``HISTFILE=<path>`` anywhere in a command (an assignment, a prefix): judged against the listed history files.
_HISTFILE_SET = re.compile(r"""\bHISTFILE=(['"]?)([^'"\s;&|)]+)""")


def _names_listed_history(command: str) -> str:
    """The listed history file a ``HISTFILE=`` assignment in *command* points a shell at ("" when none does)."""
    # Compared as one file is (path_spelling.compared): where folders ignore case (a Mac's APFS), HISTFILE=~/.ZSH_HISTORY
    # IS ~/.zsh_history, and a program reading it through the variable read the person's history unrefused.
    home = path_spelling.compared(os.path.expanduser("~"))
    listed = [path_spelling.compared(f"~/{name}") for name in SHELL_HISTORY]
    for match in _HISTFILE_SET.finditer(command):
        value = match.group(2).replace("${HOME}", "~").replace("$HOME", "~")
        spelled = path_spelling.compared(value)
        spelled = "~" + spelled[len(home):] if spelled.startswith(home + "/") else spelled
        if any(fnmatch.fnmatchcase(spelled, place) for place in listed):
            return value
    return ""


def _prints_history(command: str) -> str:
    """The way *command* prints the person's shell history, or "": atuin's or mcfly's history verbs, an
    INTERACTIVE shell's ``history`` / ``fc -l`` (only an interactive shell loads the history), reading a history
    file into a shell's list (``fc -R``, ``history -r``: any shell, review of 3e150eb868), a ``HISTFILE=`` naming a
    listed history file, or any program given ``$HISTFILE``.

    What this can not see (stated): an interactive shell wrapped by another program (``script``, ``expect``,
    ``tmux send-keys``) that runs the builtins inside it; a history kept at a path no list names."""
    if (listed := _names_listed_history(command)):
        return f"HISTFILE={listed}"
    runs = list(program_runs(command))
    interactive = any(word.rsplit("/", 1)[-1] in _SHELLS and "i" in _short_flags(arguments) for word, arguments, _ in runs)
    for word, arguments, _ in runs:
        name = word.rsplit("/", 1)[-1].lower()
        plain = _plain(arguments)
        if name in _HISTORY_TOOLS and plain[:1] and plain[0] in _HISTORY_TOOLS[name]:
            return f"{name} {plain[0]}"
        if (name == "fc" and "R" in _short_flags(arguments)) or (name == "history" and "r" in _short_flags(arguments)):
            return f"{name} -{'R' if name == 'fc' else 'r'}: a history file read into a shell"
        if interactive and (name == "history" or (name == "fc" and "l" in _short_flags(arguments))):
            return f"an interactive shell's {name}"
        if name not in _PRINTS_ITS_WORDS and any(marker in each for each in arguments for marker in _HISTFILE):
            return f"{name} $HISTFILE"
    return ""


def _prints_dev_token(command: str) -> str:
    """The token-printing verb *command* runs (``git credential fill``, ``gh auth token`` …), or ""."""
    for word, arguments, _ in program_runs(command):
        plain = _plain(arguments, _GIT_VALUED)
        name = word.rsplit("/", 1)[-1].lower()
        helper = name.removeprefix("git-") if name.startswith("git-" + _HELPER_PREFIX) else ""
        if is_program(word, "git") and plain[:1] == ["credential"] and plain[1:2] and plain[1] in _GIT_CREDENTIAL_PRINTS:
            return f"git credential {plain[1]}"
        if is_program(word, "git") and plain[:1] and plain[0].startswith(_HELPER_PREFIX):
            helper, plain = plain[0], plain[1:]
        if helper and "get" in plain:   # after any helper option with a value (--file <path> get)
            return f"git {helper} get"
        if is_program(word, "gh") and plain[:2] == ["auth", "token"]:
            return "gh auth token"
        if is_program(word, "gh") and plain[:2] == ["auth", "status"] and ({"--show-token"} & set(arguments) or "t" in _short_flags(arguments)):
            return "gh auth status --show-token"
    return ""
