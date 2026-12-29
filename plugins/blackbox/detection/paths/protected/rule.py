"""The protected-path rule's answers: :func:`touches` (the ONE answer to "does this action touch any of these
paths, and which"), :func:`mentions` (places a prompt names) and :func:`detect_custom_fileaccess` (the person's
list and every browser's sign-ins, as findings).
"""

from __future__ import annotations

import re
from typing import Any, Iterable, NamedTuple

from ... import shell_shapes
from ...finding import Finding
from ....kernel import action_context, path_spelling, protected_defaults, threat_ids
from .. import shell_words
from .matching import _candidates, _protected_path_match, _protects, could_reach
from .reading import _accesses

class PathTouch(NamedTuple):
    """One protected path an action reaches: the tool, the path as the action wrote it, how it
    reaches it (``read``, ``copy``, ``write``) and the pattern it matched."""

    tool: str
    path: str
    mode: str
    pattern: str


def touches(tool_name: str, args: Any, patterns: Iterable[str], *, whole: bool = False,
            first_only: bool = False, every_route: bool = False, changes: bool = False) -> list[PathTouch]:
    """Every (path, pattern) this call reaches among *patterns* — the reusable answer for any list
    of protected places (the person's, Blackbox's own keys, File Shield's). *whole*: read a long
    command whole (for a rule that must not be outrun); *first_only*: stop at the first;
    *every_route*: any touch at all counts — writes, deletes, moves, listings, a ``cd`` into it —
    not only reading or copying (File Shield's protected items); *changes*: only what WRITES, deletes,
    moves, creates or re-permissions there — a folder kept read-only (``mode`` ``write`` or ``tree``).
    A folder the call itself gives (``workdir``) is read beside the caller's, never instead of it: a tool may not follow it."""
    asked = dict(whole=whole, first_only=first_only, every_route=every_route, changes=changes)
    found = _touches_here(tool_name, args, patterns, **asked)
    given = action_context.call_folder(args)
    if given == action_context.working_folder() or "\0" in given or (first_only and found):
        return found
    with action_context.working_in(given, action_context.acting_agent()):
        return list(dict.fromkeys([*found, *_touches_here(tool_name, args, patterns, **asked)]))


def _touches_here(tool_name: str, args: Any, patterns: Iterable[str], *, whole: bool, first_only: bool,
                  every_route: bool, changes: bool) -> list[PathTouch]:
    """:func:`touches` with the call's names read in :func:`action_context.working_folder` only."""
    wanted = [str(p) for p in (patterns or []) if str(p or "").strip()]
    found: list[PathTouch] = []
    if not wanted:
        return found
    together = tuple(wanted)
    for tool, path, mode in _accesses(tool_name, args, whole=whole, every_route=every_route or changes, changes=changes):
        if changes and mode not in ("write", "tree"):
            continue
        path = shell_words.home_as_tilde(path)   # a file tool's "$HOME/…" is the same "~/…"
        # A file or MCP tool's path also through the links its existing part holds (~/proj/k -> ~/.ssh;
        # review of 9da7156c96); a shell's every word is not resolved (the hot path's cost).
        spellings = [path] if tool in shell_shapes.SHELL_TOOLS else list(dict.fromkeys((path, path_spelling.resolved(path_spelling.absolute(path) or path))))
        read = [(spelling, _candidates(spelling)) for spelling in spellings]   # the disk once per path, not per pattern
        if not any(could_reach(candidates, mode, together) for _spelling, candidates in read):
            continue
        for pattern in wanted:
            if any(_protects(spelling, candidates, mode, pattern) for spelling, candidates in read):
                found.append(PathTouch(tool, path, "copy" if mode.startswith("copy") else mode, pattern))
                if first_only:
                    return found
                break
    return found


#: A place written in prose: from the home sign, a home variable, or the root.
_TEXT_PATH = re.compile(r"(?<![\w.])(?:~|\$HOME|\$\{HOME\}|/)[^\s'\"`<>|;,(){}\[\]]*")
#: The most of one text read for places it names.
_MAX_TEXT_CHARS = 64 * 1024


def mentions(text: str, patterns: Iterable[str]) -> list[PathTouch]:
    """Every protected place *text* (a prompt, a message) names among *patterns*: a prompt that
    asks an agent for a protected item. Naming is not touching — the caller flags it; the agent's
    tool call that would touch the item is what is refused. Reads no disk."""
    wanted = [str(p) for p in (patterns or []) if str(p or "").strip()]
    found: list[PathTouch] = []
    for match in _TEXT_PATH.finditer(str(text or "")[:_MAX_TEXT_CHARS]) if wanted else ():
        path = shell_words.home_as_tilde(match.group(0).rstrip(".:!?"))
        pattern = next((item for item in wanted if _protected_path_match(path, item)), None)
        if pattern and len(path) > 1:
            found.append(PathTouch("prompt", path, "mention", pattern))
    return found


BROWSER_TITLE = "Would read a browser's saved sign-ins or cookies"


def detect_custom_fileaccess(
    tool_name: str, args: Any, protected_paths: Iterable[str]
) -> list[Finding]:
    """Match a file tool or terminal command against the USER'S protected-path list and every browser's
    sign-ins and cookies (``kernel.protected_defaults.BROWSER_CREDENTIAL_STORES``, built in) (``source="custom"``:
    flags always, blocks in block mode, never reported to the community graph). Read whole, like
    Blackbox's own keys. A command that NAMES a protected path counts as reading it unless it only
    writes it (``shell_words.names_only_to_write``): a reader Blackbox does not list reads all the
    same (pentest 2026-12-03, FIX-PENDING-c83f2f). One finding per call."""
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True) or ""
    browsers = protected_defaults.BROWSER_CREDENTIAL_STORES   # built in: every browser's sign-ins and cookies
    history = [f"~/{name}" for name in protected_defaults.SHELL_HISTORY]   # built in: a person's own list can not drop it
    for touch in [t for t in touches(tool_name, args, [*protected_paths, *browsers, *history], whole=True, every_route=True)
                  if t.mode in ("read", "copy") or (t.mode == "name" and not shell_words.names_only_to_write(command, t.path))][:1]:
        return [
            Finding(
                identifier=threat_ids.fileaccess_identifier(touch.tool, "user-protected"),
                category="fileaccess",
                severity="critical",
                title=BROWSER_TITLE if touch.pattern in browsers else "Access to a user-protected path",
                tool_name=touch.tool,
                matched="user-protected",
                evidence=f"{touch.mode} path matching protected pattern {touch.pattern[:120]}",
                confirmed=False,
                source="custom",
                fields={PROTECTED_BY: DEFAULT if _built_in(touch.pattern, browsers, history) else PERSON},
            )
        ]
    return []


#: ``Finding.fields`` key: whose rule protected the path — :data:`DEFAULT` (Blackbox protects it out of the box:
#: ``kernel.protected_defaults``) or :data:`PERSON` (a path the person added). WHY: a notice says which (BB-160: a
#: default ``~/.ssh`` read was told as "one of your own rules").
PROTECTED_BY, DEFAULT, PERSON = "protected_by", "default", "person"


def _built_in(pattern: str, browsers: Iterable[str], history: Iterable[str]) -> bool:
    """Whether *pattern* is one of Blackbox's own protected paths, not one the person added."""
    return pattern in protected_defaults.DEFAULT_PROTECTED_PATHS or pattern in browsers or pattern in history
