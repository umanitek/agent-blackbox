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
#: Options whose value is a command only for one program (``rsync -e``, ``tar -I``, ``man -P``), also as
#: the last letter of a run of short options (``rsync -ae cmd``, ``tar -cI cmd``).
_PROGRAM_COMMAND_OPTIONS = {"rsync": ("-e",), "tar": ("-I", "-F"), "gtar": ("-I", "-F"), "bsdtar": ("-I",), "man": ("-P",)}
#: The shortest spelling of a long option still read as one of :data:`COMMAND_OPTIONS`: GNU programs
#: take any unambiguous prefix (``--to-comman=``, ``--use-compress-prog=``, ``--compress-prog=``).
_MIN_PREFIX_CHARS = 5
#: ``git -c key=value`` keys whose value git runs; ``pager.<cmd>`` and ``alias.<name>`` (a ``!cmd``) too.
_GIT_COMMAND_KEYS = frozenset({"core.pager", "core.sshcommand", "core.editor", "core.fsmonitor", "core.askpass", "diff.external",
                               "sequence.editor", "credential.helper", "gpg.program", "gpg.ssh.program", "merge.tool",
                               "uploadpack.packobjectshook", "interactive.difffilter"})
#: ``ssh -o Key=value`` keys whose value ssh runs on this machine.
_SSH_COMMAND_KEYS = frozenset({"proxycommand", "localcommand", "knownhostscommand"})
_SSH_PROGRAMS = frozenset({"ssh", "scp", "sftp", "rsync"})


def _is_command_option(name: str, program: str) -> bool:
    """True when option *name* of *program* takes a command: a listed one, a long option written
    as a prefix of a listed one, or a short-option run ending in the program's command letter."""
    if name in COMMAND_OPTIONS or name in _PROGRAM_COMMAND_OPTIONS.get(program, ()):
        return True
    if name.startswith("--"):
        return len(name) >= _MIN_PREFIX_CHARS and any(option.startswith(name) for option in COMMAND_OPTIONS)
    return bool(re.fullmatch(r"-[A-Za-z]{2,12}", name)) and any(name.endswith(option[1:]) for option in _PROGRAM_COMMAND_OPTIONS.get(program, ()))


def _keyed_command(program: str, word: str, following: str) -> str:
    """The command in a ``key=value`` setting handed to *program*: ``git -c core.pager=cmd``,
    ``ssh -o ProxyCommand=cmd`` (``-oProxyCommand=cmd``, ``-o 'ProxyCommand cmd'``); "" for none."""
    if program == "git" and word in ("-c", "--config-env"):
        key, _sep, value = following.partition("=")
        if key.lower() in _GIT_COMMAND_KEYS or key.lower().startswith(("pager.", "alias.")):
            return value.lstrip("!")
    if program in _SSH_PROGRAMS and word.startswith("-o"):
        setting = word[2:] or following
        key, _sep, value = re.sub(r"^([A-Za-z]+)[ \t]+", r"\1=", setting.strip("'\"")).partition("=")
        if key.lower() in _SSH_COMMAND_KEYS:
            return value
    return ""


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
        following = words[index + 1] if index + 1 < len(words) else ""
        if has_value and _is_command_option(name, program):
            found.append(_command_value(value))
        elif not has_value and _is_command_option(word, program) and following:
            found.append(_command_value(following))
        found.append(_command_value(_keyed_command(program, word, following)))
    return [each for each in found if each]
