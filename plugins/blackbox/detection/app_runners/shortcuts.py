"""Programs that make another macOS app run work OUTSIDE Blackbox for an agent: Shortcuts and Automator
(LOOP-007 cycle 5, the review's residual on the on-request launch agents; DOM-007 N25).

The agent attack (hooks-only agents, with no sandbox to refuse the launch agents): a shortcut or an
Automator workflow can run a shell script, and it runs in Shortcuts' or Automator's process, so no hook
sees what it does. Each route is refused (Block mode):

* ``shortcuts run`` / ``view`` (``list``, ``sign`` and help stay allowed: they run nothing);
* ``osascript`` (AppleScript or JavaScript) that addresses Shortcuts or Shortcuts Events;
* ``open`` of a ``shortcuts:`` link, or of the Shortcuts app (``-a Shortcuts``, ``-b com.apple.shortcuts``);
* ``automator`` (it runs the workflow it is given).

Read through the shared program reader (:mod:`.command_line.program_runs`): quoting, wrappers,
variables, ``sh -c`` and ``python -c`` do not hide them.

Usage::

    detect_app_runner("terminal", {"command": "shortcuts run 'Clean up'"})   # -> [Finding(...)]
"""

from __future__ import annotations

import os
import re
from typing import Any

from .. import shell_shapes
from ...kernel import action_context, path_spelling
from ..command_line.program_runs import is_program, program_runs
from ..paths import guard_patch
from ..finding import Finding
from ...kernel import threat_ids

MATCHED = "app-runner"
TITLE = "Would have Shortcuts or Automator run work outside Blackbox"
ADVICE = ("A shortcut or an Automator workflow can run a shell script in another app's process, where Blackbox's checks "
          "do not reach. Run the steps as ordinary commands instead, or ask the person to run the shortcut.")
#: ``shortcuts`` verbs that run nothing.
_SHORTCUTS_HARMLESS = frozenset({"list", "sign", "help", "-h", "--help"})
#: Shortcuts addressed by AppleScript or JavaScript for Automation (``tell application "Shortcuts Events"``,
#: ``Application("Shortcuts")``, by bundle id too).
_SHORTCUTS_ADDRESSED = re.compile(r"""application\s*+(?:id\s*+)?\(?\s*+["']\s*(?:Shortcuts(?:\s+Events)?|com\.apple\.shortcuts(?:\.events)?)\s*["']""",
                                  re.IGNORECASE)
#: The most of a script file read to judge it.
_MAX_SCRIPT_BYTES = 256 * 1024
_SHORTCUTS_APP = re.compile(r"^(?:Shortcuts(?:\.app)?|com\.apple\.shortcuts(?:\.events)?|.*/Shortcuts\.app/?)$", re.IGNORECASE)


def _script_file_text(path: str) -> str:
    """The text of an AppleScript file *path* names (relative to the call's working folder), as UTF-8 and as
    UTF-16 (a compiled ``.scpt`` keeps its names that way); "" when it can not be read. Bounded."""
    folder = action_context.working_folder() or os.getcwd()
    full = os.path.join(folder, path_spelling.home_expanded(path))
    try:
        with open(full, "rb") as handle:
            data = handle.read(_MAX_SCRIPT_BYTES)
    except (OSError, ValueError):   # ValueError: characters no path may hold
        return ""
    return data.decode("utf-8", "replace") + "\n" + data.decode("utf-16-le", "replace")


def _osascript_addresses_shortcuts(rest: list[str], command: str) -> bool:
    """Whether an ``osascript`` with arguments *rest* (in *command*) addresses Shortcuts: in its ``-e`` code, in
    the script file it names (read from disk) or, as the script may be written or fed by the same command
    (a heredoc into a file or into osascript's input, ``echo … | osascript``), anywhere in *command*."""
    if "-e" in rest:
        return bool(_SHORTCUTS_ADDRESSED.search(" ".join(rest)))
    script = next((each for at, each in enumerate(rest) if not each.startswith("-") and not (at and rest[at - 1] in ("-l", "-s"))), "")
    return bool(_SHORTCUTS_ADDRESSED.search(command) or (script and _SHORTCUTS_ADDRESSED.search(_script_file_text(script))))


def _runs_other_app(command: str) -> str:
    """The program by which *command* makes Shortcuts or Automator run work, or ""."""
    for word, rest, _ in program_runs(command):
        if is_program(word, "shortcuts"):
            verb = next((each for each in rest if not each.startswith("-") or each in _SHORTCUTS_HARMLESS), "")
            if verb.lower() not in _SHORTCUTS_HARMLESS:
                return "shortcuts"
        elif is_program(word, "automator"):
            if not rest or any(each not in ("-h", "--help") for each in rest):
                return "automator"
        elif is_program(word, "osascript") and _osascript_addresses_shortcuts(rest, command):
            return "osascript"
        elif is_program(word, "open"):
            if any(each.lower().startswith("shortcuts:") or _SHORTCUTS_APP.match(each) for each in rest):
                return "open"
    return ""


def detect_app_runner(tool_name: str, args: Any) -> list[Finding]:
    """One finding when a shell call makes Shortcuts or Automator run work (see the module doc)."""
    tool = (tool_name or "").strip().lower()
    if tool not in shell_shapes.SHELL_TOOLS:
        return []
    # A plain apply_patch body (Codex) is a patch, not commands: take it out of the WHOLE command first
    # (guard_patch.split, the argument form inside ``bash -lc '…'`` too), then read the rest the shared way,
    # with what nested shells run appended (command_from_args).
    rest = guard_patch.split(shell_shapes.whole_command_from_args(tool_name, args))[0]
    program = _runs_other_app(shell_shapes.command_from_args(tool_name, {"command": rest}))
    if not program:
        return []
    return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="critical",
                    title=TITLE, advice=ADVICE, tool_name=tool, matched=MATCHED, evidence=f"{program} runs work in another app",
                    confirmed=False, source="custom", fields={})]


__all__ = ["MATCHED", "detect_app_runner"]
