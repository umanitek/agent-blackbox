"""What one call reads, copies, writes or names — the paths the protected-path rule judges.

:func:`_accesses` answers ``(tool, path, mode)`` for a file tool's path, every path a terminal command reads,
copies or archives (through :mod:`..shell_files`), the paths in code a code tool runs, and a command or path any
other tool carries. The rest of the rule (:mod:`.matching`, :mod:`.rule`) judges those paths.
"""

from __future__ import annotations

import re
from typing import Any

from ... import action_parsing, shell_shapes
from .. import shell_files, shell_words

#: Tools that run code directly, with the code in ``args["code"]`` (Hermes's ``execute_code`` runs Python).
CODE_TOOLS = frozenset({"execute_code", "code_execution", "run_code", "run_python", "python"})
#: Argument names any tool carries a command to run under (a shell by another name).
_COMMAND_ARG = re.compile(r"^(?:command|cmd|script|shell|argv|args|exec)$", re.IGNORECASE)


def _accesses(tool_name: str, args: Any, *, whole: bool = False, every_route: bool = False,
              changes: bool = False) -> list[tuple[str, str, str]]:
    """``(tool, path, mode)`` for each file this call reads or copies: the file tool's
    path, every path a terminal command reads, copies or archives (``mode`` is ``read`` or
    ``copy``; where a copy writes is left out), the paths in code a code tool runs, and — for
    any other tool (an MCP tool, a search tool) — a command it carries and the paths in its
    arguments. *whole*: read a long command whole (Blackbox's own protection) rather than by
    the bounded window every other check reads. *every_route*: also where a command WRITES and
    every path it names at all (``ls``, ``rm``, ``touch``, ``cd`` …) — for a list nothing may touch
    by any route (File Shield's protected items), not only what would leave a secret. *changes*:
    with *every_route*, a named path counts only for a command that changes it (:data:`_CHANGE_COMMANDS`)."""
    access = action_parsing.file_access_arg(tool_name, args) or action_parsing.glob_reach(tool_name, args)
    if access:   # a glob: its fixed folder searched for names like its last part (FIX-0585)
        return [(access["tool"], access["path"], access["mode"])]
    tool = (tool_name or "").strip().lower()
    if tool in CODE_TOOLS and isinstance(args, dict) and isinstance(args.get("code"), str):
        return [(tool, arg.path, "copy" if arg.recursive else "read")
                for arg in shell_files.code_file_args(args["code"])]   # KI-470
    if tool in shell_shapes.SHELL_TOOLS:
        return _command_accesses(tool, shell_shapes.command_from_args(tool_name, args), every_route=every_route, changes=changes)
    if not isinstance(args, dict):
        return []
    found: list[tuple[str, str, str]] = []
    for key, value in action_parsing.tool_strings(args)[0]:   # any depth, lists too (LOOP-002 c73), bounded
        if value.strip() and _COMMAND_ARG.search(key):
            found += _command_accesses(tool, shell_shapes.with_nested_commands(value[:_MAX_ARG_CHARS]),
                                       every_route=every_route, changes=changes)
    mode = ("write" if changes and _WRITING_TOOL.search(tool) else
            "copy" if re.search(r"grep|search|find|copy|archive|zip|sync", tool) else "read")
    return found + [(tool, path, mode) for path in action_parsing.read_paths(tool_name, args)]   # NOT_READ: fail closed


#: The most of one non-shell argument read as a command.
_MAX_ARG_CHARS = 200_000



def _command_accesses(tool: str, command: str, *, every_route: bool = False, changes: bool = False) -> list[tuple[str, str, str]]:
    """The reads and copies of *command*, through the one shell-path parser (:mod:`.shell_files`);
    *every_route*: also its writes and every path it names (:func:`_named_paths`); *changes*: only
    its writes and the paths named to a command that changes them."""
    names = _find_names(command) if "find" in command else ()
    found = [(tool, arg.path, "write" if arg.destination else "copy-names:" + "\x00".join(names)
              if arg.command == "find" and names else "copy" if arg.recursive else "read")
             for arg in shell_files.shell_file_args(command) if every_route or not arg.destination]
    if not every_route:
        return found
    named = [(tool, path, "tree" if verb in _TREE_COMMANDS else "write" if changes else "name")
             for path, verb in _named_paths(command) if not changes or verb in _CHANGE_COMMANDS]
    return [each for each in found if each[2] == "write"] + named if changes else found + named


#: Commands that act on a folder's whole tree (delete, move, re-own, re-permission, sync, pack):
#: naming a folder that HOLDS a protected item reaches the item too (deleting ~/Work removes ~/Work/Taxes).
_TREE_COMMANDS = frozenset({"rm", "rmdir", "mv", "chmod", "chown", "chgrp", "chflags", "xattr", "trash", "srm",
                            "shred", "unlink", "find", "rsync", "ditto", "tar", "zip", "7z", "cp", "scp", "ln",
                            "del", "rd", "remove-item", "move-item", "copy-item", "robocopy", "xcopy"})
#: Commands that change what they name (a folder kept read-only refuses them): delete, move, link,
#: create, re-own, re-permission, a redirect (``>``). Readers that may also write (``sed``, ``dd``) are left to the sandbox.
_CHANGE_COMMANDS = frozenset({">", "rm", "rmdir", "mv", "chmod", "chown", "chgrp", "chflags", "xattr", "trash", "srm", "shred",
                              "unlink", "ln", "touch", "mkdir", "truncate", "tee", "install", "del", "rd", "remove-item",
                              "move-item", "rename-item", "new-item", "set-content", "add-content", "out-file"})
#: A non-shell tool (an MCP tool) whose name says it writes the path it is given.
_WRITING_TOOL = re.compile(r"write|edit|create|delete|remove|move|rename|patch|save|upload|mkdir", re.IGNORECASE)


def _named_paths(command: str) -> list[tuple[str, str]]:
    """Every path *command* names in any word, whatever the command does with it (``rm``, ``ls``,
    ``touch``, ``chmod``, ``mv``, a redirect target, ``cd``), with variables set on the line put in,
    a relative path placed under the folder an earlier ``cd`` moved to, and the home folder
    written ``~``. WHY: for an item nothing may touch, an unknown command naming it is enough —
    the list of commands that read files can never be complete. Each comes with its command's name."""
    words = shell_words.with_variables(shell_words.words(command))
    folder, found, index, verb = "", [], 0, ""
    while index < len(words):
        word = words[index]
        name = word.rsplit("/", 1)[-1].lower()
        if name in ("cd", "pushd"):
            moved, index = shell_files.cd_target(words, index, folder)
            folder, verb = moved, ""
            if moved:
                found.append((moved, "cd"))
            continue
        index += 1
        if word in shell_words.SEPARATORS:
            verb = ""
            continue
        if not verb and not word.startswith("-") and "=" not in word[:1]:
            verb = name   # the first word of a segment is its command (``sudo`` passes it on)
            if verb in ("sudo", "doas", "env", "nohup", "time", "command", "exec", "xargs"):
                verb = ""
            if not _NAMES_PLACE.search(word):
                continue
        if word.startswith("-") or not _NAMES_PLACE.search(word):
            continue
        path = word.split("=", 1)[1] if word.startswith(("if=", "of=")) else word
        if folder and not shell_words.is_anchored(path):
            path = folder.rstrip("/") + "/" + path.removeprefix("./")
        redirected = index > 1 and words[index - 2] in (">", ">>", ">|", "&>", "&>>")   # a redirect target is written
        found.append((shell_words.home_as_tilde(path), ">" if redirected else verb))
    return list(dict.fromkeys(found))


#: A word that can name a place: a slash, the home sign, a home variable or a leading dot.
_NAMES_PLACE = re.compile(r"/|^~|^\$HOME|^\$\{HOME\}|^\.")


def _find_names(command: str) -> tuple[str, ...]:
    """The ``-name`` / ``-iname`` patterns a ``find`` in *command* picks files by."""
    words = shell_words.words(command)
    return tuple(words[index + 1] for index, word in enumerate(words[:-1]) if word in ("-name", "-iname"))
