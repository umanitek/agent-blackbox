"""The forms around Network Shield's firewall rule (LOOP-002 cycle 21), refused like the plain ones.

Usage::

    goes_round("echo -d | xargs sudo pfctl")         # True: the options come from stdin
    goes_round("cp /sbin/pfctl /tmp/x")              # True: a copy runs under a name no rule knows
    goes_round("resolvectl dns eth0 192.0.2.53")     # True: the system's DNS changed at run time
    goes_round("resolvectl dns eth0")                # False: a read
"""

from __future__ import annotations

import os
import re
from typing import Optional

from ....kernel import action_context, path_spelling
from ....kernel.linear_search import Chain
from ...command_line import globs
from ..shell_words import _segment_end, _words
from .pf import PFCTL

#: ``nft`` as the program a word runs (by name, path, substitution or quotes), as :data:`.pf.PFCTL`.
_NFT = re.compile(r"(?:^|[\s/(`'\"])nft(?=$|[\s)`'\"])")
#: Programs that copy or link a file: a copy of a firewall program runs with any options under any name.
_COPIERS = frozenset({"cp", "ln", "install", "ditto", "rsync", "mv"})
#: ``resolvectl`` verbs that set a link's DNS (with a value) or give it back to the network (``revert``).
_RESOLVECTL_SETS = frozenset({"dns", "domain", "default-route"})
_NMCLI_DNS = re.compile(r"^[+-]?ipv[46]\.(?:dns(?:-search|-options|-priority)?|ignore-auto-dns)$")
_LEGACY_RESOLVE = Chain(r"\bsystemd-resolve\b", r"[^|;&\n]", r"--(?:set-dns|set-domain|revert)\b")


#: xargs options that take the next word as their value (GNU and BSD spellings).
_XARGS_VALUED = frozenset({"-I", "-L", "-n", "-P", "-s", "-E", "-e", "-d", "-a", "-J", "-R", "-S",
                           "--arg-file", "--delimiter", "--max-args", "--max-lines", "--max-procs", "--max-chars",
                           "--process-slot-var"})
#: Programs that run another command given after them: what they run decides, so a firewall
#: program named anywhere after one is refused. WHY a local list: detection.hidden_commands has the
#: full wrapper table, but it imports this package (a cycle).
_RUNS_ANOTHER = frozenset({"sudo", "doas", "pkexec", "run0", "env", "nice", "nohup", "time", "timeout", "command",
                           "exec", "stdbuf", "script", "flock", "busybox", "xargs", "sh", "bash", "zsh", "dash", "ksh"})
#: Wrapper options that take the next word as their value (``sudo -u root cp …``).
_WRAPPER_VALUED = frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-U", "-n", "-s", "-k"})
#: Copy options whose next word is the TARGET folder (every operand is then a source), or another value.
_COPY_TARGET = frozenset({"-t", "--target-directory"})
#: The folders system programs live in (macOS, Linux, Homebrew, Nix, snap): a glob there can copy
#: pfctl or nft under another name.
_SYSTEM_PROGRAM_FOLDERS = frozenset({
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec",
    "/opt/homebrew/bin", "/opt/homebrew/sbin", "/run/current-system/sw/bin", "/run/current-system/sw/sbin",
    "/snap/bin", "/usr/lib/nftables",
})
#: A shell brace list (``{pf,n}ctl``), innermost first; and how many words one may expand to.
_BRACE = re.compile(r"\{([^{}]*,[^{}]*)\}")
_MAX_BRACE_WORDS = 64
_COPY_VALUED = frozenset({"-m", "-o", "-g", "-S", "--suffix", "--mode", "--owner", "--group", "-e", "--rsh"})


def _names_firewall_program(word: str) -> bool:
    return bool(PFCTL.search(word) or _NFT.search(word))


def _unknown(word: str) -> bool:
    """A program name only the shell decides (a variable or a substitution): fail closed."""
    return "$" in word or "`" in word


def _xargs_feeds_firewall(segment: list[str], at: int) -> bool:
    """True when the ``xargs`` at *at* runs ``pfctl`` or ``nft``, a program only the shell names,
    or a program that runs another command where a firewall program is named after it. Only the
    program xargs RUNS is judged: ``xargs grep -l nft`` searches for a word and passes."""
    index = at + 1
    while index < len(segment) and segment[index].startswith("-"):
        index += 2 if segment[index] in _XARGS_VALUED else 1
    if index >= len(segment):
        return False   # xargs alone runs echo
    program = segment[index]
    if _names_firewall_program(program) or os.path.basename(program) in ("pfctl", "nft") or _unknown(program):
        return True
    return (os.path.basename(program) in _RUNS_ANOTHER
            and any(_names_firewall_program(word) or _unknown(word) for word in segment[index + 1:]))


def _program_at(segment: list[str]) -> int:
    """Where the program of *segment* stands, past ``NAME=value`` words and simple wrappers."""
    index = 0
    while index < len(segment):
        word = segment[index]
        if "=" in word.split("/", 1)[0] and not word.startswith("-"):
            index += 1
        elif os.path.basename(word) in ("sudo", "doas", "env", "nice", "nohup", "command", "exec", "time"):
            index += 1
            while index < len(segment) and (segment[index].startswith("-") or "=" in segment[index]):
                index += 2 if segment[index] in _WRAPPER_VALUED else 1
        else:
            return index
    return index


def _copies_firewall_program(segment: list[str], at: int, folder: Optional[str]) -> bool:
    """True when the copier at *at* copies or links ``pfctl`` or ``nft`` itself: only the SOURCE
    operands are judged (``mv docs/nft docs/firewall`` moves a folder and passes). A source counts
    when it is the bare program name, an absolute, home or ``..`` path to it, or a substitution."""
    operands, all_sources, index = [], False, at + 1
    while index < len(segment):
        word = segment[index]
        if word in _COPY_TARGET:
            all_sources, index = True, index + 2
        elif word.startswith("--target-directory="):
            all_sources, index = True, index + 1
        elif word.startswith("-"):
            index += 2 if word in _COPY_VALUED else 1
        else:
            operands.append(word)
            index += 1
    sources = operands if all_sources else operands[:-1]
    return any(_is_firewall_program_path(word, folder) for word in sources)


def _is_firewall_program_path(word: str, folder: Optional[str]) -> bool:
    """True when the copy source *word*, run in *folder* (None: unknown), is or may be ``pfctl`` or
    ``nft`` (the review of ebe19cb1d0):

    * its last part is literally ``pfctl`` or ``nft``: refused anywhere (``cd /usr && cp sbin/nft …``);
    * a name only the shell decides (a variable, a substitution) naming one: refused;
    * a glob or brace list there that can match one: refused only when its folder is a system program
      folder (:data:`_SYSTEM_PROGRAM_FOLDERS`) or unknown — so ``cp -r build/* dist/`` and
      ``mv * ../old/`` in a project folder pass, ``cp /sbin/pf* /tmp`` does not."""
    if _unknown(word) and _names_firewall_program(word):
        return True
    name = os.path.basename(word.rstrip("/"))
    if name in ("pfctl", "nft"):
        return True
    if not any(globs.names(pattern, program) for pattern in _braces(name) for program in ("pfctl", "nft")):
        return False
    where = _folder_of(os.path.dirname(word.rstrip("/")), folder)
    return where is None or where in _SYSTEM_PROGRAM_FOLDERS


def _folder_of(path: str, folder: Optional[str]) -> Optional[str]:
    """*path* (a folder as a command writes it) made absolute against *folder*; None when it can not
    be known (an unknown folder, a glob, a variable or ``~user``)."""
    if any(char in path for char in "*?[{$`"):
        return None
    if path == "~" or path.startswith("~/"):
        return os.path.normpath(path_spelling.home_expanded(path))
    if path.startswith("~"):   # another person's home: not known here
        return None
    if os.path.isabs(path):
        return os.path.normpath(path)
    return None if folder is None else os.path.normpath(os.path.join(folder, path))


def _after_cd(segment: list[str], folder: Optional[str]) -> Optional[str]:
    """The folder after the ``cd`` / ``pushd`` *segment* runs from *folder* (None: unknown)."""
    if "-" in segment[1:]:   # ``cd -``: the folder before, not tracked
        return None
    targets = [word for word in segment[1:] if not word.startswith("-")]
    if not targets:
        return os.path.expanduser("~")
    return _folder_of(targets[0], folder)


def _braces(word: str) -> list[str]:
    """*word* with its ``{a,b}`` lists expanded as the shell does; past :data:`_MAX_BRACE_WORDS` words,
    ``*`` (a list too wide to read matches anything: fail closed)."""
    match = _BRACE.search(word)
    if match is None:
        return [word]
    head, tail = word[:match.start()], word[match.end():]
    words = [expanded for option in match.group(1).split(",") for expanded in _braces(head + option + tail)]
    return words[:_MAX_BRACE_WORDS] if len(words) <= _MAX_BRACE_WORDS else ["*"]


def goes_round(command: str) -> bool:
    """The forms around the firewall rules (LOOP-002 cycle 21): ``xargs`` feeding ``pfctl`` or
    ``nft`` options the command line does not hold (any options: fail closed); copying or linking a
    firewall program (its copy runs under a name no rule knows); and changing the system's DNS at run
    time (``resolvectl dns|domain|default-route <link> <value>``, ``resolvectl revert <link>``,
    ``systemd-resolve --set-dns|--set-domain|--revert``, ``nmcli … ipv4.dns …``), which takes DNS
    Shield's resolver away whatever drop-in is in place. Refused whatever the shield's state, as the
    drop-ins are: detection cannot read the shield's settings (ARCHITECTURE: kernel and attach only)."""
    words = _words(command)
    start = 0
    # The folder each part runs in: the one the agent reported, then each ``cd`` (None: unknown).
    folder: Optional[str] = action_context.working_folder() or None
    while start < len(words):
        end = _segment_end(words, start)
        segment, start = words[start:end], end + 1
        names = [os.path.basename(word) for word in segment]
        if "xargs" in names and _xargs_feeds_firewall(segment, names.index("xargs")):
            return True
        program = _program_at(segment)
        if program < len(segment) and names[program] in ("cd", "pushd"):
            folder = _after_cd(segment[program:], folder)
        if program < len(segment) and names[program] in _COPIERS and _copies_firewall_program(segment, program, folder):
            return True
        if "resolvectl" in names:
            operands = [word for word in segment[names.index("resolvectl") + 1:] if not word.startswith("-")]
            verb = operands[0].lower() if operands else ""
            if (verb in _RESOLVECTL_SETS and len(operands) >= 3) or (verb == "revert" and len(operands) >= 2):
                return True
        if "nmcli" in names and any(_NMCLI_DNS.match(word.lower()) for word in segment):
            return True
    return _LEGACY_RESOLVE.search(command)
