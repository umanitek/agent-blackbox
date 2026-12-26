"""How a shell command line reads — the words it splits into and what they do.

* :mod:`.lexer` — the ONE shell lexer every check splits a command line through (quotes, escapes,
  per-word Windows paths, subshell brackets, brace expansion); :mod:`..paths.shell_words` is its
  front for the path checks.
* :mod:`.escalation_shapes` — the dangerous shapes a command has (``rm -rf /etc``, ``curl … | sh``),
  judged on its words; :mod:`..shell_shapes` names them for a tool call.
* :mod:`.dependency_installs` — which packages a command installs by name; named by
  :mod:`..action_parsing` for its callers.
* :mod:`.tar_words` — how ``tar`` names its archive and whether it writes it, every spelling.
* :mod:`.valued_commands` — the commands hidden in a variable's or an option's value
  (``PAGER=cmd``, ``tar --to-command=cmd``), for :mod:`..hidden_commands`.

Import the module you need (``from ..command_line import lexer``): this entry holds only :class:`Commands` and
imports nothing of the plugin, so the path checks can stand on the lexer without an import cycle.
"""

from __future__ import annotations


class Commands(str):
    """A command line with every command it hands on, one per line — and :attr:`each` of them on its own.

    A check may read it as the text it is; a reader that splits words asks :func:`commands_of` and splits each command
    apart. WHY (BB-174): a command handed on may be any string of a script (``it's done``). Split as one text, its
    apostrophe closed only at the next string's, and hid the command between them, or never, and spoiled every word.
    A slice of it is plain text: cut :attr:`each`, not the whole.

    Usage::

        read = Commands("python3 a.py\\nit's done", ("python3 a.py", "it's done"))
        commands_of(read)      # ("python3 a.py", "it's done"); commands_of("ls") is ("ls",)
    """

    each: tuple[str, ...]

    def __new__(cls, text: str, each: tuple[str, ...]) -> Commands:
        made = super().__new__(cls, text)
        made.each = each
        return made

    def __eq__(self, other: object) -> bool:
        # The same text cut elsewhere reads otherwise: an answer remembered for one is not the other's.
        return isinstance(other, str) and str.__eq__(self, other) and (not isinstance(other, Commands) or self.each == other.each)

    def __ne__(self, other: object) -> bool:   # str has its own, which would not ask __eq__
        return not self == other

    __hash__ = str.__hash__


def commands_of(command: str) -> tuple[str, ...]:
    """Each command of *command* that is to be split on its own: a plain text is one."""
    return command.each if isinstance(command, Commands) else (command,)


__all__ = ["Commands", "commands_of"]
