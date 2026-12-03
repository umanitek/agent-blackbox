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
from ...kernel import agent_hosts, remote_hosts

#: The folder a command is taken to start in when no ``cd`` has said otherwise.
START_FOLDER = "~"
#: Commands that only read what they are given: a line naming a guarded place may hold only these.
READ_ONLY = frozenset({
    "cat", "less", "more", "head", "tail", "ls", "ll", "stat", "file", "wc", "grep", "egrep", "fgrep", "rg", "ag",
    "diff", "cmp", "jq", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "du", "tree", "test", "[", "cd", "pushd",
    "popd", "realpath", "readlink", "basename", "dirname", "sort", "uniq", "cut", "nl", "tac", "xxd", "hexdump",
    "strings", "od", "base64", "open", "pwd", "true", "which", "column", "df", "mdfind", "mdls",
})
#: Commands that only ADD a new entry and never change one already there: a folder that merely
#: holds a guarded place may be given to them (``mkdir -p ~/Documents``), a guarded place never.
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
#: A bare wildcard inside quoted text (``echo '*/30 * * * *'``) is text, not the files of the
#: folder the command runs in (KI-614: a cron line was refused as a change to Blackbox).
_WILDCARD_IN_TEXT = re.compile(r"^[*?]+$")
#: Commands that copy: a guarded place may be what they read, never where they write.
_COPIES = frozenset({"cp", "rsync", "scp", "ditto", "zip"})
#: Words that run another command: the command after them is the one judged.
_WRAPPERS = frozenset({"sudo", "env", "nohup", "time", "command", "exec", "nice", "builtin", "doas"})
_FIND_ACTS = frozenset({"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls"})
#: ``git`` subcommands that rewrite the working tree: run in the checkout an install loads from, they rewrite Blackbox.
_GIT_REWRITES = frozenset({"checkout", "reset", "stash", "clean", "restore", "pull", "merge", "rebase", "switch", "apply",
                           "revert", "rm", "mv", "cherry-pick", "am"})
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


def worth_reading(line: str, folder: str) -> bool:
    """True when *line* could name a guarded place: it holds a path-like sign, or an earlier
    ``cd`` moved into (or above) a guarded place, where a bare file name is enough."""
    return bool(_CAN_NAME_A_PLACE.search(line)) or (folder != START_FOLDER and guard_places.reaches(folder))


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


def _place(word: str, folder: str) -> str:
    """*word* as a path, joined onto the folder an earlier ``cd`` moved to when it is relative."""
    if folder == START_FOLDER and word.strip("./") == "":
        return word      # "." with no ``cd`` before it: the folder the agent works in is not known
    if folder and not os.path.isabs(os.path.expanduser(os.path.expandvars(shell_files._home_as_tilde(word)))):
        return folder.rstrip("/") + "/" + word.removeprefix("./")
    return word


#: What a command line's words name: nothing, only a folder ABOVE a guarded place, or the place.
NAMES_NOTHING, HOLDS_ONE, NAMES_ONE = 0, 1, 2


def _named_places(words: list[str], folder: str) -> int:
    """:data:`NAMES_ONE` when one of *words* — or a word inside one that was quoted, or the value
    of a ``--flag=value`` / ``NAME=value`` — names a guarded place (or a wildcard matching one);
    :data:`HOLDS_ONE` when they name only a folder that holds one; else :data:`NAMES_NOTHING`."""
    level = NAMES_NOTHING
    for word in words:
        pieces = [(word, False), *((value, False) for value in word.split("=", 1)[1:]),
                  *((piece, True) for piece in (word.split() if " " in word else []))]
        for piece, in_text in pieces:
            if in_text and folder == START_FOLDER and _WILDCARD_IN_TEXT.match(piece):
                continue
            path = _place(_UNQUOTED.sub("", piece), folder) if piece else ""
            if not path or (in_text and _ROOT_IN_TEXT.match(path)) or not guard_places.reaches(path):
                continue
            if not guard_places.holds(path):
                return NAMES_ONE
            level = HOLDS_ONE
    return level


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
        return bool(rest) and "c" in rest[0].lstrip("-") and "x" not in rest[0].lstrip("-")
    if name == "plutil":                           # ``-p`` / ``-lint`` / ``-type`` print; every other verb writes
        return bool(rest) and rest[0] in ("-p", "-lint", "-type", "-help") and "-o" not in rest
    if name == "plistbuddy":                       # only ``-c Print…`` commands read; Add / Set / Delete / Merge / Import write
        commands = [rest[at + 1] for at, word in enumerate(rest[:-1]) if word == "-c"]
        return bool(commands) and all(command.strip().lower().startswith("print") for command in commands)
    if name in ("sed", "gsed", "perl", "yq", "awk", "gawk"):
        return not any(word.startswith("--in-place") or (word.startswith("-") and not word.startswith("--") and "i" in word)
                       for word in rest)
    return name in READ_ONLY


def line_changes_a_place(line: str, folder: str) -> tuple[bool, str]:
    """``(changes, folder)``: whether *line*, run in *folder*, does anything to a guarded place
    but read it or sends its output onto one; and the folder the next line runs in."""
    words = shell_words.with_variables(shell_words.words(line))
    for segment in shell_words.segments(words):
        name, rest = command_of(segment)
        if name in ("cd", "pushd"):
            folder = shell_files.cd_target(segment, 0, folder)[0] or next((word for word in segment[1:] if word.startswith("$")), "")
            continue
        if _segment_changes_a_place(name, rest, segment, folder, line):
            return True, folder
    # Where output is sent is checked whatever the command was (``echo 'exit 0' > ~/.local/bin/blackbox``),
    # as written and as the shell reads it (a quoted target, one with a space: ``>> '~/Library/Application Support/x'``).
    sent = [found.group(1) or found.group(2) or "" for found in _REDIRECT_TARGET.finditer(line)]
    sent += [words[index + 1] for index, word in enumerate(words[:-1]) if word in (">", ">>")]
    return any(guard_places.reaches(_place(target, folder)) for target in sent if target), folder


#: A line that hands ssh's output to a program here that runs it (``ssh h 'echo …' | sh``): the remote
#: words then run HERE, so they are judged as local (pentest 2026-12-03).
_SSH_OUTPUT_RUN_HERE = re.compile(r"\|\s*(?:\S*/)?(?:sudo\s+|env\s+|command\s+)*(?:\S*/)?"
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
    return any(_AWK_ACTS.search(word) and any(guard_places.reaches(_place(path, folder)) for path in awk_program_paths(word))
               for word in rest)


def _segment_changes_a_place(name: str, rest: list[str], segment: list[str], folder: str, line: str) -> bool:
    """True when one simple command (*name* with words *rest*) changes a guarded place.

    Judging a persistence place (``guard_places.STARTS`` / ``PROGRAMS``) the program run is not
    one of the places it names (``/opt/homebrew/bin/git status``), and a folder that only HOLDS
    one is not reached (deleting ``~/.ssh`` leaves nothing that starts by itself)."""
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
    segment = segment[:_program_at(segment) + 1] + rest
    named = _named_places(_without_a_run_folder(segment, folder) if own else rest, folder)
    if guard_places.inside(folder) and rest:
        named = NAMES_ONE
    if named == NAMES_NOTHING or (named == HOLDS_ONE and not own):
        return False
    if name in guard_landing.LANDING_COPIES:
        # Judged by what LANDS, not by the folder word: ``cp notes.md ~`` writes ``~/notes.md``.
        return guard_landing.copy_writes_a_place(name, segment, folder)
    if name in _COPIES:
        written = [arg.path for arg in shell_files.shell_file_args(" ".join(segment)) if arg.destination]
        return any(guard_places.reaches(_place(path, folder)) for path in written)
    if guard_landing.extracts(name, rest):
        return guard_landing.unpack_writes_a_place(name, rest, folder)
    if guard_places.scope() == guard_places.PROGRAMS:
        return name in _PROGRAM_WRITERS or (name in ("sed", "gsed", "perl") and not _only_reads(name, rest))
    if name in ("echo", "printf"):
        return bool(re.search(r"[|>]", line))          # printed into a file or another program
    if named == HOLDS_ONE and name in _ONLY_ADDS:
        return False      # it adds a folder; it cannot reach what the folder already holds (KI-591)
    return not _only_reads(name, rest)


#: Programs that, with the options below refused, only READ what they are pointed at (and may
#: write a copy or an archive ELSEWHERE): the commands a sandboxed agent may sweep a folder ABOVE a
#: protected item with, the kernel skipping the item (FIX-0626, owner decision D-14).
SWEEP_READERS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "du", "ls", "tree", "wc", "stat", "file", "find", "zip",
                           "tar", "cp", "head", "tail", "sort", "uniq", "cut", "tr", "cat", "less", "more"})
#: Options that make one of them delete, move, run a program or write where it was pointed.
_SWEEP_REFUSED = {"find": {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"},
                  "zip": {"-m", "--move", "-TT", "--unzip-command", "-T"}, "rg": {"--pre"},
                  "tar": {"--remove-files", "--to-command", "-x", "--extract", "--delete", "-u", "--update", "-r", "--append"}}


def only_reads_sweep(command: str) -> bool:
    """True when every simple command in *command* is a :data:`SWEEP_READERS` program without an
    option that changes, moves or runs anything — and nothing in it is decided at run time (a
    substitution, a variable program, ``eval``). Anything else: False (the hook keeps refusing)."""
    if not command or re.search(r"[`]|\$\(|<\(|>\(", command):
        return False
    found = False
    for segment in shell_words.segments(shell_words.words(command)):
        name, rest = command_of(segment)
        if not name or name not in SWEEP_READERS or _DECIDED_LATER.search(segment[_program_at(segment)]):
            return False
        refused = _SWEEP_REFUSED.get(name, set())
        if any(word.split("=", 1)[0] in refused for word in rest):
            return False
        first = rest[0] if rest else ""
        if name == "tar" and not (first == "--create" or (not first.startswith("--") and "c" in first.lstrip("-"))):
            return False   # tar only when it CREATES an archive (its first word: c, czf, -czf, --create)
        found = True
    return found

