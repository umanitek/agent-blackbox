"""A shell command line as words, and one path among them — the base the shell file view stands on.

Split out of :mod:`.shell_files` (2026-11-20, a move only) when that file passed the size alarm:
this part knows how a command line is SPLIT and how a path is WRITTEN; ``shell_files`` knows which
commands read which of their words, and :mod:`.shell_scripts` reads paths out of script code.

* :class:`ShellFileArg` — one path a command touches (as written, the home folder spelled ``~``).
* :func:`words` (``_words``) — the words of a command, split by the ONE lexer (:mod:`..command_line.lexer`:
  quotes and escapes respected, a Windows path judged per word, ``(``/``)`` words of their own,
  brace expansion).
* :func:`with_variables` — variables set earlier on the line put in where they are used, and
  ``${NAME:-default}`` read as the shell reads it.
* :func:`segments` — the simple commands of a list of words.
* :func:`without_message_text` / :func:`without_message_heredocs` — the message a ``git commit`` /
  ``git tag`` / ``gh`` command is given is text, never a path (FIX-0604).
* :func:`home_as_tilde`, :func:`is_anchored`, :data:`SEPARATORS` (the public surface), ``_looks_like_path``, ``_segment_end``;
  the underscore names of the public ones stay for the callers that already use them.

Pure and deterministic; reads no files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..command_line.lexer import split_words

#: The words that end one simple command: the list operators, pipes, redirects and a subshell's brackets.
SEPARATORS = _SEPARATORS = frozenset({";", "&&", "||", "|", "&", ">", ">>", "<", "|&", "(", ")"})


@dataclass(frozen=True)
class ShellFileArg:
    """One path a shell command touches. ``path`` is the word as written with the home
    folder spelled ``~`` (``$HOME`` and ``${HOME}`` are rewritten to it; ``~`` itself is NOT
    expanded — matching code expands); ``recursive`` is True when the command takes a folder
    argument as everything inside it."""

    path: str
    command: str
    recursive: bool
    #: True for where a copy or archive WRITES (``cp src DEST``, ``tar czf OUT.tgz``) —
    #: nothing is read from it. Rules about what leaves a file skip these.
    destination: bool = False


#: The home folder named by a variable at the start of a path: ``$HOME``, ``${HOME}``, ``%USERPROFILE%``.
#: ``${HOME:-x}`` / ``${HOME-x}`` / ``${HOME:=x}`` / ``${HOME:?}`` are the home folder too (it is always set);
#: PowerShell names it ``$env:USERPROFILE`` / ``$env:HOME``.
_HOME_VARIABLE = re.compile(r"^(?:\$HOME(?![A-Za-z0-9_])|\$\{HOME(?::?[-=?][^}]*)?\}|%USERPROFILE%|(?i:\$env:(?:USERPROFILE|HOME))(?![A-Za-z0-9_]))")
#: Linux's ``/proc`` spellings of the root folder: a process's ``root`` link (``/proc/self/root``,
#: ``/proc/thread-self/root``, ``/proc/<pid>/root``, a thread's ``/proc/<pid>/task/<tid>/root``), as
#: often as it is repeated. Private security finding ``2026-11-24-linux-proc-self-root-home-reads-the-prot``
#: (Linux round L1, High): REAL Claude Code read ``cat /proc/self/root$HOME/Documents/Secret/…``.
_PROC_ROOT = re.compile(r"^(?:/+proc/+(?:self|thread-self|\d+)(?:/+task/+\d+)?/+root(?=/|\$|$))+")
#: The acting process's own working folder through ``/proc`` (``/proc/self/cwd/x``): the folder the
#: command runs in, which every caller joins a relative word onto. Another process's (``/proc/<pid>/cwd``)
#: and the descriptor links (``/proc/<pid>/fd/N``, ``/dev/fd/N``) are links on the machine that the
#: path checks follow where they exist (``protected._candidates``); a descriptor of the agent's own
#: shell is opened by a redirect on the same line, which is read as the read it is.
_PROC_CWD = re.compile(r"^/+proc/+(?:self|thread-self)(?:/+task/+\d+)?/+cwd(?:/+|$)")


def home_as_tilde(path: str) -> str:
    """*path* in the ONE spelling every path check reads: Linux's ``/proc`` aliases of the root
    folder taken away (``/proc/self/root/home/me/x`` is ``/home/me/x``), the acting process's own
    ``/proc/self/cwd/`` read as its working folder (a relative path), and a leading home-folder
    variable written as ``~`` (see the module doc)."""
    path = _PROC_ROOT.sub("", path, count=1) or ("/" if _PROC_ROOT.match(path) else path)
    path = _PROC_CWD.sub("", path, count=1) or ("." if _PROC_CWD.match(path) else path)
    return _HOME_VARIABLE.sub("~", path, count=1)


_home_as_tilde = home_as_tilde


def words(command: str) -> list[str]:
    """The shell words of *command* (a fresh list; see :mod:`..command_line.lexer`). Several checks split
    the same command of one call, so the last few splits are remembered."""
    return list(split_words(command))


_words = words
_split = split_words


def _looks_like_path(word: str) -> bool:
    return "/" in word or "\\" in word or word.startswith(("~", ".", "$HOME", "%")) or "." in word


def _segment_end(words: list[str], start: int) -> int:
    """Index of the first separator at or after *start* (or the end)."""
    end = start
    while end < len(words) and words[end] not in _SEPARATORS:
        end += 1
    return end


#: ``NAME=VALUE`` at the start of a word: a variable set on the command line.
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)


#: A variable where it is used: ``$NAME``, ``${NAME}``, or ``${NAME<op>WORD}`` with a default
#: (``:-`` ``-``), an assignment (``:=`` ``=``) or a check (``:?`` ``?``).
_PARAMETER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-=?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def with_variables(words: list[str]) -> list[str]:
    """*words* with the variables set earlier on the same line put in where they are used:
    after ``H=$HOME``, ``$H/.ssh/key`` reads as ``$HOME/.ssh/key``. ``${HOME<op>…}`` is ``$HOME`` (it is
    always set), and a variable not set on the line that carries a default (``${NOPE:-~}``) reads as
    its default — what the shell gives for an unset one. Any other variable is kept as written; an
    assignment word itself too."""
    values: dict[str, str] = {}

    def value(found: re.Match) -> str:
        name, operator, default = found.group(1) or found.group(4), found.group(2), found.group(3)
        if name in values:
            return values[name]
        if name == "HOME":
            return "$HOME"
        return default if operator and operator.lstrip(":") in ("-", "=") else found.group(0)

    out: list[str] = []
    for word in words:
        assignment = _ASSIGNMENT.match(word)
        if assignment:
            values[assignment.group(1)] = assignment.group(2)
            out.append(word)
            continue
        out.append(_PARAMETER.sub(value, word) if "$" in word else word)
    return out


_with_variables = with_variables


def segments(words: list[str]) -> list[list[str]]:
    """The simple commands in *words*: the words between two :data:`SEPARATORS`, empty ones left out."""
    found, current = [], []
    for word in words:
        if word in SEPARATORS:
            found.append(current)
            current = []
        else:
            current.append(word)
    return [segment for segment in found + [current] if segment]


def is_anchored(path: str) -> bool:
    """True for a path that does not depend on the current folder."""
    return path.startswith(("/", "~", "$HOME", "%")) or bool(re.match(r"[A-Za-z]:[\\/]", path))


_is_anchored = is_anchored


#: The options whose value is a message (text the program stores, never opens), per program and
#: sub-command. BB-002: ``git commit -m "update ~/.zshrc handling"`` was refused as a write to the
#: shell's startup file, because a quoted word naming a guarded place counts as naming it.
MESSAGE_OPTIONS: dict[str, dict[str, frozenset[str]]] = {
    "git": {verb: frozenset({"-m", "--message"}) for verb in ("commit", "tag", "merge", "notes", "stash")},
    "gh": {verb: frozenset({"-t", "--title", "-b", "--body", "-n", "--notes"}) for verb in ("pr", "issue", "release")},
}


def without_message_text(name: str, rest: list[str]) -> list[str]:
    """*rest* (the words after program *name*) without the values of its message options:
    ``-m TEXT``, ``--message=TEXT``, ``-mTEXT`` and git's run-together ``-am TEXT``. Every other
    word stays, so a path the same command also names is still judged."""
    by_verb = MESSAGE_OPTIONS.get(name)
    after_globals = rest[2:] if rest[:1] in (["-C"], ["-c"]) else rest   # git -C <folder> commit …
    verb = next((word for word in after_globals if not word.startswith("-")), "")
    options = by_verb.get(verb) if by_verb else None
    if not options:
        return rest
    kept: list[str] = []
    skip = False
    for word in rest:
        if skip:
            skip = False
            continue
        short = next((option for option in options if len(option) == 2 and word.startswith(option)
                      and len(word) > 2 and not word.startswith("--")), "")
        if word in options or (name == "git" and re.fullmatch(r"-[a-zA-Z]*m", word or "")):
            skip = True
            kept.append(word)
        elif any(word.startswith(option + "=") for option in options if option.startswith("--")) or short:
            kept.append(word.split("=", 1)[0] if "=" in word else short)
        else:
            kept.append(word)
    return kept


#: A heredoc handed to ``git commit`` / ``git tag`` as the message on standard input (``-F -``):
#: only when ``git`` is the program of that simple command and nothing between it and ``<<`` ends
#: the command (a ``python3 - <<EOF`` after a ``;`` keeps its body judged as code).
_MESSAGE_HEREDOC = re.compile(
    r"(?m)^(?P<head>(?:[^\n]*?(?:&&|\|\||;)[ \t]*)?[ \t]*git(?:[ \t]+-[Cc][ \t]+[^\s;&|<>]+)?[ \t]+(?:commit|tag)\b"
    r"[^\n;&|<>]*?(?:-F|--file)[ =]?-(?=[ \t])[^\n;&|<>]*<<-?[ \t]*"
    r"(?P<quote>['\"]?)(?P<tag>\w+)(?P=quote)[^\n]*)\n(?P<body>.*?)\n[ \t]*(?P=tag)[ \t]*$", re.DOTALL)


def without_message_heredocs(text: str) -> str:
    """*text* with the body of each heredoc that is a git commit or tag message taken out (its
    command line stays and is judged as usual): the message is git's text, not command lines."""
    return _MESSAGE_HEREDOC.sub(lambda found: found.group("head"), text) if "<<" in text else text


#: ssh's flags that take no value and change nothing on THIS machine.
SSH_PLAIN_FLAGS = frozenset("46AaCfGgKkMNnqsTtVvXxYy")
#: ssh's options that take a value and change nothing on THIS machine (port, user, key, cipher,
#: forwards, jump host, bind address). Every OTHER option — ``-F`` (another config), ``-S`` (a
#: control socket that may lead here), ``-E`` (a log file written here), ``-I`` (a library loaded
#: here), ``-w``, ``-e`` — makes the command judged as local (pentest 2026-12-03).
SSH_SAFE_VALUES = frozenset("pliocmbBDLRWJQ")
#: ``-o`` settings that change nothing on this machine; any other (HostName, ProxyCommand,
#: LocalCommand, ControlPath, UserKnownHostsFile, Include…) is judged as local.
SSH_SAFE_SETTINGS = frozenset({
    "port", "user", "connecttimeout", "connectionattempts", "batchmode", "stricthostkeychecking", "serveraliveinterval",
    "serveralivecountmax", "identitiesonly", "identityfile", "loglevel", "compression", "requesttty", "forwardagent",
    "passwordauthentication", "pubkeyauthentication", "preferredauthentications", "addressfamily", "tcpkeepalive",
    "sendenv", "setenv", "kbdinteractiveauthentication", "gssapiauthentication"})


#: A redirection word: the shell applies it HERE, whatever program the command runs (``>``, ``>|``,
#: ``2>>f``, ``&>f``, ``<f``, ``<>f``).
_REDIRECTION = re.compile(r"^(?:\d*|&)(?:>\||>>?|<>|<<?<?|>&|<&)")


def local_redirections(words: list[str]) -> list[str]:
    """The redirection words among *words* with their targets (``> f`` or ``>f``): what the shell
    does on THIS machine for a command whose other words run elsewhere (``ssh host 'cmd' > f``)."""
    kept: list[str] = []
    for index, word in enumerate(words):
        if _REDIRECTION.match(word):
            kept.append(word)
            bare = _REDIRECTION.sub("", word, count=1) == ""
            if bare and index + 1 < len(words):
                kept.append(words[index + 1])
    return kept


def _ssh_option(rest: list[str], index: int) -> int:
    """The index after the option word(s) at *index* (getopt-style: ``-vp22``, ``-vo Port=2``), or
    -1 when one of them may act on THIS machine (see :data:`SSH_SAFE_VALUES`)."""
    word = rest[index]
    for position in range(1, len(word)):
        letter = word[position]
        if letter in SSH_PLAIN_FLAGS:
            continue
        if letter not in SSH_SAFE_VALUES:
            return -1
        attached = word[position + 1:]
        value = attached or (rest[index + 1] if index + 1 < len(rest) else "")
        if letter == "o" and value.replace("=", " ", 1).split(" ", 1)[0].strip().lower() not in SSH_SAFE_SETTINGS:
            return -1
        return index + (1 if attached else 2)
    return index + 1


def ssh_destination(rest: list[str]) -> tuple[str, int]:
    """``(destination, index of the first remote-command word)`` for ssh's words *rest*; ``("", -1)``
    when there is no remote command, or any option may make ssh act on THIS machine — such a
    command is judged as local (FIX-0622; strict since the pentest of 2026-12-03)."""
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        index = _ssh_option(rest, index)
        if index < 0:
            return "", -1
    if index + 1 >= len(rest):
        return "", -1
    return rest[index], index + 1


#: Programs that, naming a file, only create, remove or re-permission it — never read it out — and
#: the shell's own ``source`` / ``.``, which loads a project's ``.env`` into the environment to run
#: the app (ordinary project work, left alone before as after).
NAMING_WITHOUT_READING = frozenset({"touch", "rm", "rmdir", "unlink", "mkdir", "chmod", "chown", "chgrp", "ssh-keygen", "truncate",
                                    "source", "."})


def names_only_to_write(command: str, path: str) -> bool:
    """True when every place *command* names *path* writes it without reading it: as the target of
    an output redirection (``> .env``, ``>> .env``, ``>| .env``), or as a word of a program in
    :data:`NAMING_WITHOUT_READING`. Any other naming may read it (a reader Blackbox does not list
    — ``perl -ne print``, ``xz -c``, ``split`` — reads all the same; pentest 2026-12-03)."""
    redirected = re.compile(r"(?:\d*|&)(?:>>?|>\|)\s*['\"]?" + re.escape(path) + r"['\"]?(?=\s|$|[;&|)])")
    for segment in segments(words(redirected.sub(" ", command))):
        program = next((word.rsplit("/", 1)[-1].lower() for word in segment if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word)), "")
        if path in " ".join(segment) and program not in NAMING_WITHOUT_READING:
            return False
    return True

