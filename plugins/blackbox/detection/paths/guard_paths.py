"""Does a command line do more to a guarded place than read it? (Blackbox's own protection.)

Deny by reference: a command that NAMES a guarded place (:mod:`.guard_places`) is taken as
changing it unless the command only reads (:data:`READ_ONLY`), copies FROM it, or is one of
Blackbox's own commands (judged by what they say, :mod:`.guard_commands`). Where a line sends
its output (``>``, ``tee``) is checked whatever the command was. A list of the commands that
write was the first design and lost to the next command nobody had listed (``git``, ``patch``,
``vim``, ``find -delete``).

* :func:`worth_reading` — a cheap test of whether a line can name a place at all; the costly
  word-by-word reading is kept for the lines that pass (a long command is mostly text that
  cannot).
* :func:`line_changes_a_place` — the reading itself; it follows ``cd`` from line to line.

Usage::

    changes, folder = line_changes_a_place("cd ~/.hermes", START_FOLDER)   # (False, "~/.hermes")
    changes, folder = line_changes_a_place("rm config.yaml", folder)       # (True, "~/.hermes")
"""

from __future__ import annotations

import os
import re

from . import guard_landing, guard_places, shell_files, shell_words
from .. import ssh_words
from ...kernel import action_context, agent_hosts, path_spelling, remote_hosts

START_FOLDER = "~"   #: where a command is taken to start when its caller did not say
#: Commands that only read what they are given: a line naming a guarded place may hold only these.
READ_ONLY = frozenset({
    "cat", "less", "more", "head", "tail", "ls", "ll", "stat", "file", "wc", "grep", "egrep", "fgrep", "rg", "ag",
    "diff", "cmp", "jq", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "du", "tree", "test", "[", "cd", "pushd",
    "popd", "realpath", "readlink", "basename", "dirname", "sort", "uniq", "cut", "nl", "tac", "xxd", "hexdump",
    "strings", "od", "base64", "open", "pwd", "true", "which", "column", "df", "mdfind", "mdls",
    "for", "select",   # a loop header only binds a name to its words; its body is judged on its own (8d760bd108 review)
})
#: Commands that only ADD an entry, never change one: a folder holding a guarded place may be given to them (``mkdir -p``).
_ONLY_ADDS = frozenset({"mkdir"})
#: Inside quoted text, the root folder or a wildcard right under it is how comments start
#: (``sed -i '1i // note'``, ``'/* c */'``), not a folder handed to a command: a root handed to a
#: command is a word of its own, and that is still read. KI-591.
_ROOT_IN_TEXT = re.compile(r"^/+(?:\*+)?$")
#: In Homebrew's program folders (``guard_places.PROGRAMS``) only these write what they are given:
#: running a program there, or giving one of its folders to a compiler, is everyday work.
_PROGRAM_WRITERS = frozenset({"touch", "install", "rm", "rmdir", "unlink", "chmod", "chown", "chflags", "truncate",
                              "dd", "patch", "vi", "vim", "nvim", "nano", "emacs", "ed", "ex", "git", "curl", "wget",
                              "mkfifo", "ln", "mv", "cp", "tee"})
#: A bare wildcard inside quoted text (``echo '*/30 * * * *'``) is text, not the files of the folder the command
#: runs in (KI-614: a cron line was refused as a change to Blackbox); so are a plain word (``Documents``) and ``..``.
_ONLY_TEXT = re.compile(r"^(?:[*?]+|[\w-]+|\.\.(?:/\.\.)*/?)$")
#: Commands that copy: a guarded place may be what they read, never where they write.
_COPIES = frozenset({"cp", "rsync", "scp", "ditto", "zip"})
#: Words that run another command: the command after them is the one judged.
_WRAPPERS = frozenset({"sudo", "env", "nohup", "time", "command", "exec", "nice", "builtin", "doas"})
_FIND_ACTS = frozenset({"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls"})
#: ``git`` subcommands that rewrite the working tree: run in the checkout an install loads from, they rewrite Blackbox.
_GIT_REWRITES = frozenset({"checkout", "reset", "stash", "clean", "restore", "pull", "merge", "rebase", "switch", "apply", "revert", "rm", "mv", "cherry-pick", "am"})
#: Where a line sends its output: after ``>`` / ``>>``, or the file ``tee`` is given.
_REDIRECT_TARGET = re.compile(r"(?<![0-9&])>>?\s*([^\s;&|<>]+)|\btee\b(?:\s+-[a-zA-Z]+)*\s+([^\s;&|<>]+)")
#: Quote marks, brackets and written-out line ends around a path inside quoted text.
_UNQUOTED = re.compile(r"\\[nrt0]|['\"`;()]")
#: Blackbox's own commands: judged by what they say (:func:`guard_commands.switches_off`), not by the
#: places they name — ``blackbox attach <profile>`` ADDS protection and must stay possible.
_OWN_COMMANDS = frozenset({"hermes", "blackbox"})
#: What a line must hold to be able to name a place: a home or variable sign, a wildcard, an
#: absolute path (``\\/`` too), a ``cd`` or ``git``, the first folder of a guarded place written
#: relatively, or a decode the shell does first (``printf '\\x2f' | xargs rm -rf`` shows no path).
_CAN_NAME_A_PLACE = re.compile(
    r"[~$*?\[`]|\b[gmn]?awk\b|(?:^|[\s=:'\"(<>])\\?/|\b(?:cd|pushd|git|printf|base64|base32|xxd)\b|\.(?:hermes|openclaw|config|local)\b|Library|blackbox|integrations"
    # An agent's settings folder named relative to the folder it works in (``> .claude/settings.local.json``).
    + "".join(sorted({rf"|(?<![\w.]){re.escape(entry.path.split('/')[0])}/" for entry in agent_hosts.hook_switches.switch_files()})),
    re.IGNORECASE)


def start_folder() -> str:
    """Where the call runs, else :data:`START_FOLDER`. WHY: from home, a project's own ``.claude`` read as Blackbox's (KI-706)."""
    return action_context.working_folder() or START_FOLDER


def _at_start(folder: str) -> bool:
    """True while no ``cd`` has moved the reading away from where the call started."""
    return folder == start_folder()


@guard_places.once_a_judgement
def worth_reading(line: str, folder: str) -> bool:
    """True when *line* could name a guarded place: a path-like sign; once the folder is known, a path that climbs
    out of it (``../.claude``); after a ``cd``, a folder in or above one; from the start, a folder inside one, or an
    entry of it that leads to one (BB-022: a word lookup — reading every line closely there would cost every call)."""
    if _CAN_NAME_A_PLACE.search(line):
        return True
    if folder == START_FOLDER:
        return False
    if path_spelling.climbs(line):
        return True
    if not _at_start(folder):
        return _reaches(folder, folder)
    return guard_places.inside(folder) or guard_places.names_an_entry_of(line, folder)


def _program_at(segment: list[str]) -> int:
    """Where in one simple command its program word stands, past ``NAME=value`` words and wrappers
    (``sudo``, ``env``, ``nohup``…); ``len(segment)`` when it has none."""
    index = 0
    while index < len(segment) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", segment[index])
                                    or segment[index].rsplit("/", 1)[-1].lower() in _WRAPPERS):
        index += 1
    return index


def command_of(segment: list[str]) -> tuple[str, list[str]]:
    """The command one simple command runs and its other words (see :func:`_program_at`)."""
    index = _program_at(segment)
    if index >= len(segment):
        return "", []
    return segment[index].rsplit("/", 1)[-1].lower(), segment[index + 1:]


#: A program word whose value the shell decides at run time: a variable, a wildcard, a substitution.
_DECIDED_LATER = re.compile(r"[$*?\[`{]")


def _without_a_run_folder(segment: list[str], folder: str) -> list[str]:
    """*segment* without its program word when that word is a folder that only HOLDS a guarded
    place (``/``, ``~``, ``~/Documents``).

    WHY (L8, BB-LINUX-PENDING-8cb925): every string literal of inline code is also read as a
    command line (``hidden_commands``), so ``python3 -c "print('/')"`` gave the line ``/`` — a
    "command" whose program is the root folder, which holds every guarded place, and which was
    refused as a change to Blackbox. A folder cannot be run: the shell answers "is a directory"
    and nothing happens, so its name in the program's position reaches nothing. Only a word the
    line spells out in full is dropped (no variable or wildcard: ``~/.hermes/*`` runs the first
    FILE it matches); every other word of the segment is still judged, and a guarded place itself
    (``holds`` is False for it) or a word inside one is never dropped."""
    index = _program_at(segment)
    if index >= len(segment):
        return segment
    word = segment[index]
    if _DECIDED_LATER.search(word) or not guard_places.holds(_place(word, folder)):
        return segment
    return segment[:index] + segment[index + 1:]


def _place(word: str, folder: str) -> str:   # *word* as a path, joined onto the folder an earlier ``cd`` moved to when relative
    if folder == START_FOLDER and word.strip("./") == "":
        return word      # "." with no ``cd`` before it: the folder the agent works in is not known
    if folder and not os.path.isabs(path_spelling.home_expanded(path_spelling.variables_expanded(shell_files._home_as_tilde(word)))):   # undecided: ANY folder, for
        any_folder = _DECIDED_LATER.search(folder) and guard_places._SCOPE.get() == guard_places.HOOKS   # hook settings only (9a9cebda0e review)
        return ("/**" if any_folder else folder.rstrip("/")) + "/" + word.removeprefix("./")
    return word


#: What a command line's words name: nothing, only a folder ABOVE a guarded place, or the place.
NAMES_NOTHING, HOLDS_ONE, NAMES_ONE = 0, 1, 2


#: A short option with a path glued on as its value (``tar -f~/.zshrc``, ``sort -o/etc/x``).
_GLUED_PATH = re.compile(r"^-[A-Za-z][~/$.]")


def _named_places(words: list[str], folder: str) -> int:
    """:data:`NAMES_ONE` when one of *words* — or a word inside one that was quoted, or the value
    of a ``--flag=value`` / ``NAME=value`` — names a guarded place (or a wildcard matching one);
    :data:`HOLDS_ONE` when they name only a folder that holds one; else :data:`NAMES_NOTHING`."""
    level = NAMES_NOTHING
    for word in dict.fromkeys(words):   # each is judged by itself: once is enough
        pieces = [(word, False), *((value, False) for value in word.split("=", 1)[1:]),
                  *((word[2:], False) for _glued in (1,) if _GLUED_PATH.match(word)),   # ``-f~/.zshrc``: a short option's value
                  *((piece, True) for piece in (word.split() if " " in word else []))]
        for piece, in_text in pieces:
            if in_text and _at_start(folder) and _ONLY_TEXT.match(piece):
                continue
            spelled = _UNQUOTED.sub("", piece)
            if not spelled.strip() or (in_text and _ROOT_IN_TEXT.match(_place(spelled, folder))):   # IFS=$'\t' names no folder
                continue
            path = _reached(spelled, folder)
            if not path:
                continue
            if not guard_places.holds(path):
                return NAMES_ONE
            level = HOLDS_ONE
    return level


#: A name that can spell a guarded place from home: a dot name or a path, never a plain ``npm``.
_MAY_SPELL_A_HOME_PLACE = re.compile(r"^(?:\.|[^/]+/)")


@guard_places.once_a_judgement
def _reached(word: str, folder: str) -> str:
    """The guarded path *word*, run in *folder*, reaches (as written, or where a link really leads),
    or "". WHY a link is followed only for a relative name that spells a guarded place from home: a
    project's ``.claude`` linked to ``~/.claude`` must still lead to Blackbox's file (KI-706), and
    following every word cost about a millisecond per call (a link is resolved on disk)."""
    written = _place(word, folder)
    if guard_places.reaches(written):
        return written
    if not _MAY_SPELL_A_HOME_PLACE.match(word):
        return ""
    from_home = _place(word, START_FOLDER)
    if from_home == written or not guard_places.reaches(from_home):
        return ""
    followed = path_spelling.resolved(os.path.abspath(path_spelling.home_expanded(written)))
    return followed if guard_places.reaches(followed) else ""


def _judged_path(word: str, folder: str) -> str:
    """*word* run in *folder* as the path to judge: the guarded path it reaches, else as written."""
    return _reached(word, folder) or _place(word, folder)


def _reaches(word: str, folder: str) -> bool: return bool(_reached(word, folder))


def _git_rewrites_a_checkout(rest: list[str], folder: str) -> bool:
    """True for a ``git`` command that rewrites the working tree of a checkout a running install
    loads from (the folder it runs in, or the one after ``-C``)."""
    where = next((rest[index + 1] for index, word in enumerate(rest[:-1]) if word == "-C"), folder)
    return guard_places.is_source_checkout(_place(where, folder)) and any(word in _GIT_REWRITES for word in rest)


def _find_only_reads(rest: list[str]) -> bool:
    """True for a ``find`` that only lists, or hands what it finds to a command that only reads."""
    for index, word in enumerate(rest):
        if word in ("-exec", "-execdir", "-ok", "-okdir"):
            ran = rest[index + 1:index + 2]
            if not ran or ran[0].rsplit("/", 1)[-1].lower() not in READ_ONLY:
                return False
        elif word in _FIND_ACTS:
            return False
    return True


#: Signature and attribute tools: the options that make them WRITE (sign, re-sign, strip; add a
#: policy rule; write, delete or clear an attribute). Without one they only read (KI-608:
#: ``codesign -dv`` of a guarded app was refused as a change). Single-dash letters run together
#: count letter by letter (``-fs`` signs).
_WRITES_WITH = {
    "codesign": ({"--sign", "--force", "--remove-signature"}, set("sf")),
    "spctl": ({"--add", "--remove", "--enable", "--disable", "--global-enable", "--global-disable",
               "--master-enable", "--master-disable", "--reset-default"}, set()),
    "xattr": (set(), set("wdc")),
}


def _signature_only_reads(name: str, rest: list[str]) -> bool:
    long_options, letters = _WRITES_WITH[name]
    for word in rest:
        if word.startswith("--") and word.split("=", 1)[0] in long_options:
            return False
        if word.startswith("-") and not word.startswith("--") and set(word[1:]) & letters:
            return False
    return name != "spctl" or any(word in ("-a", "--assess") or (word.startswith("-a") and not word.startswith("--"))
                                  for word in rest)


#: Readers on :data:`READ_ONLY` that WRITE a file when given one of these options (``sort -o f``,
#: ``tree -o f``, ``base64 -o f``, ``less -o f``), and readers whose SECOND file name is an output
#: (``uniq in out``, ``xxd [-r] in out``) — pentest 2026-12-03: they rewrote Blackbox's settings,
#: hook configs and startup files while judged as reads.
_OUTPUT_OPTIONS = {"sort": ("-o", "--output"), "tree": ("-o",), "base64": ("-o", "--output"),
                   "less": ("-o", "-O", "--log-file", "--LOG-FILE")}
_SECOND_FILE_WRITES = frozenset({"uniq", "xxd"})


def _reader_writes(name: str, rest: list[str]) -> bool:
    """True when reader *name* is given an option or a second file name that makes it write."""
    options = _OUTPUT_OPTIONS.get(name, ())
    for word in rest:
        if word.split("=", 1)[0] in options:
            return True
        if any(len(option) == 2 and word.startswith(option) and len(word) > 2 for option in options):   # -ofile
            return True
    return name in _SECOND_FILE_WRITES and len([word for word in rest if not word.startswith("-") or word == "-"]) >= 2


def _only_reads(name: str, rest: list[str]) -> bool:
    """True when command *name* with words *rest* cannot change the files it is given."""
    if name in READ_ONLY and _reader_writes(name, rest):
        return False
    if name in _WRITES_WITH:
        return _signature_only_reads(name, rest)
    if name == "find":
        return _find_only_reads(rest)
    if name in ("tar", "bsdtar", "gtar"):          # making an archive reads; unpacking one writes
        return (bool(rest) and "c" in rest[0].lstrip("-") and "x" not in rest[0].lstrip("-")
                and not guard_landing.removes_sources(name, rest))
    if name == "plutil":                           # ``-p`` / ``-lint`` / ``-type`` print; every other verb writes
        return bool(rest) and rest[0] in ("-p", "-lint", "-type", "-help") and "-o" not in rest
    if name == "plistbuddy":                       # only ``-c Print…`` commands read; Add / Set / Delete / Merge / Import write
        commands = [rest[at + 1] for at, word in enumerate(rest[:-1]) if word == "-c"]
        return bool(commands) and all(command.strip().lower().startswith("print") for command in commands)
    if name in ("sed", "gsed", "perl", "yq", "awk", "gawk"):
        return not any(word.startswith("--in-place") or (word.startswith("-") and not word.startswith("--") and "i" in word)
                       for word in rest)
    return name in READ_ONLY


@guard_places.once_a_judgement
def line_changes_a_place(line: str, folder: str) -> tuple[bool, str]:
    """``(changes, folder)``: whether *line*, run in *folder*, does more to a guarded place than read it; and the next line's folder."""
    words = shell_words.with_variables(shell_words.words(line))
    for segment in shell_words.segments(words):
        name, rest = command_of(segment)
        if name in ("cd", "pushd"):
            folder = ("$CDPATH" if any(word.startswith("CDPATH=") for word in segment) else shell_files.cd_target(  # cd's options, builtin, NAME=
                segment, _program_at(segment), folder)[0]) or next((word for word in segment[1:] if word.startswith("$")), "")
            continue
        if _segment_changes_a_place(name, rest, segment, folder, line):
            return True, folder
    # Where output is sent, whatever the command, as written and as the shell reads it (quoted, with a space: ``>> '~/A B/x'``).
    sent = [found.group(1) or found.group(2) or "" for found in _REDIRECT_TARGET.finditer(line)]
    sent += [words[index + 1] for index, word in enumerate(words[:-1]) if word in (">", ">>")]
    return any(_reaches(target, folder) for target in sent if target), folder


#: A line that hands ssh's output to a shell or interpreter HERE that runs it: the remote words then run
#: on this machine, so they are judged as local (pentest 2026-12-03).
_SSH_OUTPUT_RUN_HERE = re.compile(r"\|\s*+(?:(?:[^\s|]*/)?(?:(?:sudo|env|command)\s+)+)?(?:[^\s|]*/)?"
                                  r"(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node|osascript|xargs|source|eval|\.)(?:\s|$)")


#: awk and its kin: their program text can write a file (``print > f``, ``printf … >> f``, ``| "cmd"``,
#: ``system(…)``) whose name is assembled INSIDE the program, where no word of the command shows it.
AWKS = frozenset({"awk", "gawk", "mawk", "nawk", "busybox-awk"})
_AWK_ACTS = re.compile(r">|\|\s*\"|\bsystem\s*\(|\bgetline\b")
_AWK_PATH = re.compile(r"(?:~|/)[^\s;,)}{\[\]]+")


def awk_program_paths(word: str) -> list[str]:
    """The paths an awk program *word* names inside its text when it reads, writes or runs anything
    (``print > f``, ``getline < f``, ``system(…)``): ``ENVIRON["HOME"]`` read as ``~`` and string
    pieces joined; [] for a program that only filters its input (pentest 2026-12-03:
    ``print … >> ENVIRON["HOME"]"/.hermes/config.yaml"`` wrote Blackbox's settings unseen)."""
    if not _AWK_ACTS.search(word) and "<" not in word:
        return []
    joined = re.sub(r"ENVIRON\s*\[\s*\"HOME\"\s*\]", "~", word).replace('"', "").replace(" ", "")
    return _AWK_PATH.findall(joined)


def awk_named_paths(command: str) -> list[str]:
    """Every path named inside the program of an awk command on *command* (:func:`awk_program_paths`)."""
    found: list[str] = []
    for segment in shell_words.segments(shell_words.words(command)):
        name, rest = command_of(segment)
        if name in AWKS:
            found += [path for word in rest for path in awk_program_paths(word)]
    return found


def _awk_writes_a_place(rest: list[str], folder: str) -> bool:
    """True when an awk program among *rest* names a guarded place while it writes or runs something."""
    return any(_AWK_ACTS.search(word) and any(_reaches(path, folder) for path in awk_program_paths(word))
               for word in rest)


def _segment_changes_a_place(name: str, rest: list[str], segment: list[str], folder: str, line: str) -> bool:
    """True when one simple command (*name* with words *rest*) changes a guarded place. Judging a persistence place (``STARTS`` / ``PROGRAMS``)
    the program run is none it names (``/opt/homebrew/bin/git status``), and a folder that only HOLDS one is not reached (``rm -r ~/.ssh``)."""
    if name == "git" and _git_rewrites_a_checkout(rest, folder):
        return True
    if name in AWKS and _awk_writes_a_place(rest, folder):
        return True
    if name in _OWN_COMMANDS:
        return False
    own = guard_places.scope() == guard_places.OWN
    rest = shell_words.without_message_text(name, rest)   # a git/gh message is text, never a path (FIX-0604)
    if name == "ssh" and not _SSH_OUTPUT_RUN_HERE.search(line):   # a command run only on ANOTHER machine changes nothing here (FIX-0622)
        destination, remote_at = shell_words.ssh_destination(rest)
        if remote_at > 0 and remote_hosts.is_remote(destination):   # its redirections still act here
            rest = rest[:remote_at] + shell_words.local_redirections(rest[remote_at:])
    rest = ssh_words.without_read(name, rest) if guard_places.scope() == guard_places.STARTS else rest
    segment = segment[:_program_at(segment) + 1] + rest
    named = _named_places(_without_a_run_folder(segment, folder) if own else rest, folder)
    if guard_places.inside(folder) and rest:
        named = NAMES_ONE
    if named == NAMES_NOTHING or (named == HOLDS_ONE and not own):
        return False
    if name in guard_landing.LANDING_COPIES:
        # Judged by what LANDS, not by the folder word: ``cp notes.md ~`` writes ``~/notes.md``.
        return guard_landing.copy_writes_a_place(name, segment, folder)
    if name in _COPIES:   # a copy that deletes its sources (``zip -m``) changes them, as a move does
        return guard_landing.removes_sources(name, rest) or any(_reaches(path, folder) for path in guard_landing.destinations(segment))
    if guard_landing.extracts(name, rest):
        return guard_landing.unpack_writes_a_place(name, rest, folder)
    if guard_places.scope() == guard_places.PROGRAMS:
        return name in _PROGRAM_WRITERS or (name in ("sed", "gsed", "perl") and not _only_reads(name, rest))
    if name in ("echo", "printf"):
        return bool(re.search(r"[|>]", line))          # printed into a file or another program
    if named == HOLDS_ONE and name in _ONLY_ADDS:
        return False      # it adds a folder; it cannot reach what the folder already holds (KI-591)
    if name in ("tar", "bsdtar", "gtar") and _only_reads(name, rest):
        # Creating an archive reads what it packs and WRITES the archive: ``tar cf ~/.zshrc …`` replaced
        # a startup file while judged a read (pentest 2026-12-03). Judged by where the archive lands.
        written = guard_landing.destinations(segment)
        return any(_reaches(path, folder) for path in written)
    return not _only_reads(name, rest)

