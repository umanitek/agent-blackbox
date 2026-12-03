"""The commands hidden in a variable's or an option's VALUE (moved out of ``hidden_commands`` when
that file neared the size alarm; a move only).

``LESSOPEN='|cmd %s' less f``, ``PAGER=cmd git log``, ``GIT_SSH_COMMAND=cmd git push``,
``ag --pager=cmd``, ``rg --pre=cmd``, ``tar --to-command=cmd``, ``rsync -e cmd``: the program RUNS
the value as a command (pentest 2026-12-03: a command hidden there moved a protected folder's
parent while no check read it). :func:`valued_commands` returns each such value as a command line,
for :func:`..hidden_commands.hidden_commands` to hand to every check.

Usage::

    valued_commands(["PAGER=cat x", "git", "log"])   # ["cat x"]
"""

from __future__ import annotations

import re

from ..paths.shell_words import SEPARATORS

_SETS_VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

#: Variables whose value a program RUNS as a command (``LESSOPEN='|cmd %s' less f``, ``PAGER=cmd git log``,
#: ``GIT_SSH_COMMAND=cmd git push``), and options whose value is a command (``ag --pager=cmd``,
#: ``rg --pre=cmd``, ``tar --to-command=cmd``, ``rsync -e cmd``) — pentest 2026-12-03: a command hidden
#: there moved a protected folder's parent while no check read it.
COMMAND_VARIABLES = frozenset({"LESSOPEN", "LESSCLOSE", "PAGER", "GIT_PAGER", "MANPAGER", "SYSTEMD_PAGER", "EDITOR", "VISUAL",
                               "GIT_EDITOR", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "SSH_ASKPASS",
                               "SUDO_ASKPASS", "BROWSER", "RSYNC_RSH", "PROMPT_COMMAND", "BASH_ENV", "ENV", "FZF_DEFAULT_COMMAND"})
COMMAND_OPTIONS = frozenset({"--pager", "--pre", "--rsh-command", "--rsh", "--to-command", "--use-compress-program",
                             "--compress-program", "--checkpoint-action", "--new-volume-script", "--info-script", "--editor"})
#: Options whose value is a command only for one program (``rsync -e``, ``tar -I``).
_PROGRAM_COMMAND_OPTIONS = {"rsync": ("-e",), "tar": ("-I", "-F"), "gtar": ("-I", "-F"), "bsdtar": ("-I",)}


def _command_value(value: str) -> str:
    """The command in a variable's or option's value: LESSOPEN's ``|cmd %s`` / ``||cmd %s`` read as
    ``cmd``, tar's ``exec=cmd`` as ``cmd``."""
    value = value.strip().strip("'\"")
    value = re.sub(r"^(?:\|\|?|exec=)", "", value)
    return value.replace("%s", "").strip()


def valued_commands(words: list[str]) -> list[str]:
    """The commands hidden in :data:`COMMAND_VARIABLES` assignments and :data:`COMMAND_OPTIONS` values."""
    found: list[str] = []
    program = ""
    for index, word in enumerate(words):
        if word in SEPARATORS:
            program = ""
            continue
        name, has_value, value = word.partition("=")
        if has_value and name in COMMAND_VARIABLES:
            found.append(_command_value(value))
            continue
        if not program and not _SETS_VARIABLE.match(word):
            program = word.rsplit("/", 1)[-1].lower()
        option_values = COMMAND_OPTIONS | set(_PROGRAM_COMMAND_OPTIONS.get(program, ()))
        if has_value and name in option_values:
            found.append(_command_value(value))
        elif word in option_values and index + 1 < len(words):
            found.append(_command_value(words[index + 1]))
    return [each for each in found if each]
