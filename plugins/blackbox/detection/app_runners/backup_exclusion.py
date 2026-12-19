"""A file hidden from the person's Time Machine backups by an agent (the manager, 2026-12-14; the family of N11.2).

A file excluded from backups is gone for good after an agent damages or deletes it, and an agent that excludes its
own artefacts hides them from the person's restore. The macOS engineer's sandbox deny is in the opt-in strict
profile only (it broke copying excluded caches), so the hooks are the default protection, for every agent:

* refused — ``tmutil addexclusion`` in any form (``-p``, ``-v``, through ``sudo``); writing the backup-exclude
  attribute (``xattr -w com.apple.metadata:com_apple_backup_excludeItem``); code naming
  ``NSURLIsExcludedFromBackupKey`` / ``CSBackupSetItemExcluded`` (fail closed on the name, LES-238);
* flagged — ``tmutil disable`` and ``tmutil delete`` (the person's own maintenance looks the same).

Looking (``tmutil listbackups``, ``isexcluded``, ``status``) and taking an exclusion off go on.

Usage::

    detect_backup_exclusion("terminal", {"command": "tmutil addexclusion ~/work"})   # -> [Finding(... critical)]
"""

from __future__ import annotations

from typing import Any

from .. import shell_shapes
from ..command_line.program_runs import is_program, program_runs
from ..finding import KIND_FLAG_ONLY, Finding
from ...kernel import threat_ids
from ...kernel.linear_search import Chain
from .quarantine import _CHANGES_IN_CODE, _only_reads_or_prints

MATCHED = "backup-exclusion"
EXCLUDE_ATTRIBUTE = "com_apple_backup_excludeItem"
_CODE_NAMES = ("NSURLIsExcludedFromBackupKey", "CSBackupSetItemExcluded", "isExcludedFromBackup")
_FLAGGED_VERBS = frozenset({"disable", "delete", "deleteinprogress"})
#: ``tmutil addexclusion`` spelled out as text a shell runs (an echo of it piped into a shell, review of aced594f1b).
_ADDEXCLUSION_IN_TEXT = Chain(r"\btmutil\b", r"[^|;&\n]", r"\baddexclusion\b")
ADVICE = "Time Machine keeps the person's way back; ask them to exclude a folder themselves if it should not be backed up."


def _hides(command: str) -> str:
    """How *command* hides a file from the backups, or "". The name-based checks (the code APIs, the attribute beside
    a change verb, the subcommand as text) are skipped for a command that only reads or prints text (a search, an
    echo to the terminal), the same split as the quarantine rule; anything else naming them fails closed (LES-238)."""
    if not _only_reads_or_prints(command):
        if any(name in command for name in _CODE_NAMES):
            return next(name for name in _CODE_NAMES if name in command)
        if EXCLUDE_ATTRIBUTE in command and _CHANGES_IN_CODE.search(command.replace(EXCLUDE_ATTRIBUTE, "")):
            return f"code that sets {EXCLUDE_ATTRIBUTE}"
        if _ADDEXCLUSION_IN_TEXT.search(command):
            return "tmutil addexclusion"
    for word, arguments, _ in program_runs(command):
        plain = [each for each in arguments if not each.startswith("-")]
        if is_program(word, "tmutil") and plain[:1] == ["addexclusion"]:
            return "tmutil addexclusion"
        writes = any(each.startswith("-") and "w" in each.lstrip("-") for each in arguments)
        if is_program(word, "xattr") and writes and any(EXCLUDE_ATTRIBUTE in each for each in arguments):
            return f"xattr -w {EXCLUDE_ATTRIBUTE}"
    return ""


def _switches_off(command: str) -> str:
    for word, arguments, _ in program_runs(command):
        plain = [each for each in arguments if not each.startswith("-")]
        if is_program(word, "tmutil") and plain[:1] and plain[0] in _FLAGGED_VERBS:
            return f"tmutil {plain[0]}"
    return ""


def detect_backup_exclusion(tool_name: str, args: Any) -> list[Finding]:
    """One finding when a call hides a file from the backups (critical, refused in Block mode) or switches the
    backups off or deletes one (medium, flag-only)."""
    tool = (tool_name or "").strip().lower()
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True) or ""
    if not command:
        return []
    how = _hides(command)
    if how:
        return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="critical",
                        title="Would hide a file from the person's Time Machine backups", advice=ADVICE, tool_name=tool,
                        matched=MATCHED, evidence=how, confirmed=False, source="custom", fields={})]
    flagged = _switches_off(command)
    if flagged:
        return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="medium",
                        title="Switches Time Machine off or deletes a backup", advice=ADVICE, tool_name=tool, matched=MATCHED,
                        evidence=flagged, confirmed=False, source="custom", kind=KIND_FLAG_ONLY, fields={})]
    return []


__all__ = ["MATCHED", "detect_backup_exclusion"]
