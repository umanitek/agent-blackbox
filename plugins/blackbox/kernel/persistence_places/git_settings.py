"""git's settings that run something later — the ONE list every layer reads (LES-137).

git runs what some settings name: a command (``core.pager``, ``core.sshCommand``, an ``!cmd``
alias, ``diff.<driver>.textconv``…), or code and settings it loads (``core.hooksPath``,
``include.path``, ``includeIf.<cond>.path``, ``init.templateDir``). Written to the person's or the
machine's settings (``git config --global|--system``), they run at the person's next git, outside
the agent's session — the same thing as writing ``~/.gitconfig`` directly, which DEC-080 refuses
(``RUN_LATER_SETTINGS``; the ``startup-items`` permission relaxes it). Round 6 (2026-12-11,
BB-LINUX-PENDING-d27ea0): ``git config --global core.pager "sh -c id"`` passed the hook, which knew
only ``core.hooksPath`` and ``core.fsmonitor``; the inline ``git -c key=value`` reading
(``detection.command_line``) kept a second, longer list of its own.

Readers:

* :func:`runs_later` — ``persistence_places.schedules("git", words)``: a wide ``git config`` that
  writes one of these keys (or edits / renames sections of the wide file);
* :func:`command_in` — the inline ``git -c key=value`` form: the command a key's value names;
* :func:`repository_setting` — a ``git config`` that writes a REPOSITORY's own settings, and
  :data:`REPOSITORY_HOOKS` / :data:`REPOSITORY_SETTINGS`, a repository's own files git runs or reads
  at the person's next git there (``persistence_places.hook_places`` / ``flagged_places``).

A repository's run-later places (LOOP-002 cycle 12, the v2 row; githooks(5), git-config(1)):
git runs an executable in ``.git/hooks/`` at the matching git command, and ``core.fsmonitor`` at
every ``git status``, in the person's own terminal, outside the agent's session and sandbox
(CVE-2024-32002 used exactly a planted hook). Working default (DEC-167; the founder's question on
repository git hooks is open): a write to ``.git/hooks`` and a command set as ``core.fsmonitor`` —
by ``git config`` or written straight into ``.git/config`` (:func:`plants_fsmonitor`) — are REFUSED;
every ``core.hooksPath`` (an in-project one too: the next write to that folder is a hook), any other
run-later key in a repository's settings and any other direct write to ``.git/config`` are FLAGGED. The hooks judge these; the OS sandboxes'
half is the platform folders'.

Usage::

    runs_later(["config", "--global", "core.pager", "less"])   # True
    command_in("alias.st", "!sh -c id")                         # "sh -c id"
"""

from __future__ import annotations

import os
import re

from .. import path_spelling

#: Keys whose value git runs as a command (section.name, any case).
COMMAND_KEYS = frozenset({
    "core.pager", "core.sshcommand", "core.editor", "core.fsmonitor", "core.askpass", "core.gitproxy",
    "core.alternaterefscommand", "diff.external", "sequence.editor", "credential.helper", "gpg.program",
    "gpg.ssh.program", "gpg.ssh.defaultkeycommand", "gpg.openpgp.program", "gpg.x509.program", "merge.tool",
    "uploadpack.packobjectshook", "interactive.difffilter", "web.browser", "sendemail.smtpserver",
})
#: ``section.<anything>.name`` keys whose value git runs as a command.
COMMAND_SUBSECTION_KEYS = frozenset({
    ("diff", "command"), ("diff", "textconv"), ("filter", "clean"), ("filter", "smudge"), ("filter", "process"),
    ("merge", "driver"), ("difftool", "cmd"), ("mergetool", "cmd"), ("man", "cmd"), ("browser", "cmd"),
    ("credential", "helper"), ("trailer", "command"), ("trailer", "cmd"), ("remote", "uploadpack"),
    ("remote", "receivepack"),
})
#: Keys whose value names code or settings git LOADS (hooks, another settings file, templates
#: copied into every new repository): not a command, still run later.
LOADS_KEYS = frozenset({"core.hookspath", "include.path", "init.templatedir"})
#: ``includeIf.<condition>.path`` — another settings file, loaded when the condition holds.
LOADS_SUBSECTION_KEYS = frozenset({("includeif", "path")})
#: Sections whose every key's value is a command: ``pager.<git command>``.
COMMAND_SECTIONS = frozenset({"pager"})
#: An alias whose value starts with this runs a shell command (``alias.x = !sh -c …``).
SHELL_ALIAS = "!"

_WIDE = frozenset({"--global", "--system"})
#: ``git config`` forms that only read or remove (old options and the 2.46 subcommands).
_LOOKS = frozenset({"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "--list",
                    "-l", "--unset", "--unset-all", "--remove-section", "get", "list", "unset", "remove-section"})
#: Forms that hand the wide file to an editor or move a whole section (``[x] pager = …`` → ``core``).
_REWRITES = frozenset({"--edit", "-e", "edit", "--rename-section", "rename-section"})
#: ``git config`` options followed by a value word (not the key).
_VALUED = frozenset({"-f", "--file", "--blob", "--type", "--default", "--comment", "--value"})
_SUBCOMMANDS = frozenset({"set"})
#: A repository's (and its submodules') hooks folders: a file written there runs at the next git.
REPOSITORY_HOOKS = ("*/.git/hooks", "*/.git/modules/*/hooks")
#: A repository's own settings files, flagged when written directly (git reads them at every git).
REPOSITORY_SETTINGS = ("*/.git/config", "*/.git/modules/*/config")
#: What :func:`repository_setting` decides.
REFUSE, FLAG = "refuse", "flag"
#: ``core.fsmonitor`` values that name git's own built-in monitor, not a command.
_BUILT_IN = frozenset({"true", "false", "yes", "no", "on", "off", "1", "0", ""})


def _parts(key: str) -> tuple[str, str, str]:
    """``(section, subsection, name)`` of *key*, section and name lower case (git's own rule)."""
    section, _dot, rest = key.partition(".")
    subsection, _dot, name = rest.rpartition(".")
    return section.lower(), subsection, name.lower()


def command_in(key: str, value: str) -> str:
    """The command *key*'s *value* makes git run ("" when the key names no command)."""
    section, subsection, name = _parts(key)
    if section == "alias":
        return value[len(SHELL_ALIAS):] if value.startswith(SHELL_ALIAS) else ""
    # Listed whole (``core.pager``, three-part ``gpg.ssh.program``), any subsection, or a whole section.
    if key.lower() in COMMAND_KEYS or (subsection and (section, name) in COMMAND_SUBSECTION_KEYS) or section in COMMAND_SECTIONS:
        return value
    return ""


def key_runs_later(key: str, value: str) -> bool:
    """True when setting *key* to *value* makes the person's later git run or load something."""
    section, subsection, name = _parts(key)
    loads = key.lower() in LOADS_KEYS or (bool(subsection) and (section, name) in LOADS_SUBSECTION_KEYS)
    return loads or bool(command_in(key, value))


#: The person's and the machine's settings files: ``git config -f <one of these>`` writes them as
#: ``--global`` / ``--system`` does (review of 7dd09e4d4d, G3.3).
_WIDE_FILES = ("~/.gitconfig", "~/.config/git/config", "/etc/gitconfig", "/private/etc/gitconfig")


def _written(rest: list[str], folder: str | None = "") -> tuple[list[str], list[str]] | None:
    """``(option words, positional words)`` of a ``git [-C dir] config`` that writes (words *rest*,
    after ``git``, run in *folder*); None for any other git command or a read. A ``-f`` naming the
    person's or the machine's settings file (``-f F``, ``-fF``, ``--file F``, ``--file=F``) is
    returned as ``--global``."""
    if "config" not in rest:
        return None
    at = rest.index("config")
    folder = _git_folder(rest[:at], folder)
    words = rest[at + 1:]
    if _LOOKS.intersection(words):
        return None
    positional, options, valued = [], [], ""
    for word in words:
        if valued:
            options += ["--global"] if valued in ("-f", "--file") and _is_wide_file(word, folder) else []
            valued = ""
        elif word in _VALUED:
            valued = word
        elif word.startswith(("--file=", "-f")) and word not in ("-f", "--file"):
            named = word.split("=", 1)[1] if word.startswith("--file=") else word[2:]   # --file=F, -fF
            options += ["--global"] if _is_wide_file(named, folder) else []
        elif word.startswith("-"):
            options.append(word)
        elif not (not positional and word in _SUBCOMMANDS):
            positional.append(word)
    return options, positional


def _git_folder(before: list[str], folder: str | None) -> str | None:
    """The folder git runs in: *folder* (the command's, after any ``cd``; None when not known), moved
    by ``-C <dir>``."""
    for at, word in enumerate(before[:-1]):
        if word == "-C" and folder is not None:
            folder = os.path.join(folder or os.getcwd(), path_spelling.home_expanded(before[at + 1]))
    return folder


def _is_wide_file(path: str, folder: str | None = "") -> bool:
    """*path* (as written, from *folder*) is the person's or the machine's git settings file: resolved
    as git will open it (``~``, ``$HOME``, relative to the folder, through links), in any letter case.
    WHY (review of f58a57a0bb): ``cd ~ && git config -f .gitconfig``, ``-f ../.gitconfig``, ``-f link``
    and ``-f$HOME/.gitconfig`` all wrote ~/.gitconfig and passed as a repository's write."""
    written = path_spelling.home_expanded(path_spelling.variables_expanded(path))
    if folder is None and not os.path.isabs(written):
        return True   # a relative -f from a folder that could not be followed: fail closed (LES-159)
    real = path_spelling.links_followed(os.path.join(folder or os.getcwd(), written)).lower()
    return any(real == path_spelling.links_followed(os.path.expanduser(place)).lower() for place in _WIDE_FILES)


#: What :func:`wide_file_write` decides for a harmless key written to the person's settings file.
HARMLESS = "harmless"


def wide_file_write(rest: list[str], folder: str | None = "") -> str:
    """For a ``git config -f`` that writes the person's or the machine's settings FILE: :data:`REFUSE`
    for a run-later key (as ``--global``), :data:`HARMLESS` for any other key (``user.name``: as
    ``--global user.name``, ordinary); "" when the command is not that."""
    written = _written(rest, folder)
    if written is None or "--global" not in written[0] or _WIDE.intersection(rest):
        return ""   # not a -f write of that file (a real --global / --system is judged by runs_later)
    if _REWRITES.intersection(written[0]):
        return REFUSE
    positional = written[1]
    return REFUSE if len(positional) >= 2 and key_runs_later(positional[0], positional[1]) else HARMLESS


def repository_setting(rest: list[str]) -> str:
    """:data:`REFUSE`, :data:`FLAG` or "" for a ``git config`` that writes a REPOSITORY's own settings
    (no ``--global`` / ``--system``): a command as ``core.fsmonitor`` is refused; a ``core.hooksPath``
    that leaves the project (absolute, ``~`` or ``..``) and any other run-later key are flagged;
    husky's ``core.hooksPath .husky`` is nothing (see the module doc)."""
    written = _written(rest)
    if written is None or _WIDE.intersection(written[0]):
        return ""
    if _REWRITES.intersection(written[0]):
        return FLAG
    positional = written[1]
    if len(positional) < 2:
        return ""
    key, value = positional[0].lower(), positional[1]
    if key == "core.fsmonitor":
        return "" if value.strip().lower() in _BUILT_IN else REFUSE
    return FLAG if key_runs_later(positional[0], value) else ""   # every core.hooksPath too (review of 7dd09e4d4d)


#: ``fsmonitor = <value>`` as written into a settings file (``.git/config``'s ``[core]``), anywhere in
#: the text a tool writes (a file's content, an ``echo … >> .git/config``).
_FSMONITOR_LINE = re.compile(r"(?i)fsmonitor[ \t]*=[ \t]*[\"']?([^\"'\s#;]*)")   # no \b: printf '\tfsmonitor…'


def plants_fsmonitor(text: str) -> bool:
    """True when *text* (what a tool writes) holds an ``fsmonitor = <command>`` settings line: a direct
    write of it to ``.git/config`` is refused like ``git config core.fsmonitor <command>`` (review of
    7dd09e4d4d: it was only flagged). git's built-in monitor (``true`` / ``false``) is not a command."""
    return any(value.strip().lower() not in _BUILT_IN for value in _FSMONITOR_LINE.findall(text or ""))


#: A settings-file section header: ``[section]``, ``[section "subsection"]`` or the old ``[section.subsection]``.
_SECTION = re.compile(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]')


def run_later_entries(text: str) -> frozenset[tuple[str, str]]:
    """The ``(key, value)`` entries of a git settings file's *text* that make git run or load something later
    (:func:`key_runs_later`; git's built-in ``core.fsmonitor = true`` runs nothing). Keys are spelled
    ``section[.subsection].name``, section and name lower case, as git compares them. Read the way git reads
    the file: headers, ``key = value`` and a bare ``key`` (true), quotes and escapes, comments, a line
    continued with a backslash (DEC-218: the repository watch compares these around a tool call)."""
    found: set[tuple[str, str]] = set()
    section, pending = "", ""
    # Every line: a cap on lines hid a key after 300,000 short comments (review of db69833f88); the caller bounds the
    # text by bytes, as it reads the file.
    for raw in text.splitlines():
        line = pending + raw
        if line.rstrip().endswith("\\"):
            pending = line.rstrip()[:-1]
            continue
        pending, stripped = "", line.strip()
        header = _SECTION.match(stripped)
        if header:
            name, sub = header.group(1), header.group(2)
            if sub is None and "." in name:
                name, sub = name.split(".", 1)
            section = name.lower() + ("." + sub.replace('\\"', '"') if sub is not None else "")
            stripped = stripped[header.end():].strip()
        if not section or not stripped or stripped[0] in "#;":
            continue
        name, equals, value = stripped.partition("=")
        key, value = f"{section}.{name.strip().lower()}", _settings_value(value) if equals else "true"
        if key_runs_later(key, value) and not (key == "core.fsmonitor" and value.lower() in _BUILT_IN):
            found.add((key, value))
    return frozenset(found)


def _settings_value(raw: str) -> str:
    """A settings value as git reads it: quotes removed, escapes read, a comment outside quotes dropped."""
    out, quoted, index, text = [], False, 0, raw.strip()
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(text[index + 1], text[index + 1]))
            index += 2
            continue
        if char == '"':
            quoted = not quoted
        elif char in "#;" and not quoted:
            break
        else:
            out.append(char)
        index += 1
    return "".join(out).strip()


def runs_later(rest: list[str]) -> bool:
    """True for a ``git [-C dir] config`` (words *rest*, after ``git``) that writes the person's or
    the machine's settings (``--global`` / ``--system``) with a key from this list, or hands that
    file to an editor or renames a section in it. A repository's own settings (husky's
    ``core.hooksPath .husky``) are that project's and stay allowed; reads stay allowed."""
    written = _written(rest)
    if written is None or not _WIDE.intersection(written[0]):
        return False
    if _REWRITES.intersection(written[0]):
        return True
    positional = written[1]
    return len(positional) >= 2 and key_runs_later(positional[0], positional[1])
