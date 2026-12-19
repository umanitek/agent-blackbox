"""A downloaded file's quarantine mark taken off by an agent, so the person's next open runs it unchecked (N11.2).

macOS runs Gatekeeper's check on a downloaded app only while the file carries ``com.apple.quarantine``. An agent
that removes it makes the person's next open run the app — the agent's or one it fetched — with no signature or
notarisation check, outside Blackbox's watch. The sandbox can not hold it (an app's files are the agent's to write;
the macOS engineer, LES-267), so the hooks refuse it, for every agent:

* ``xattr -d com.apple.quarantine …`` (any of ``-r``, ``-s`` with it) and ``xattr -c`` (every attribute, the mark
  too), however ``xattr`` is reached (``find -exec``, ``xargs``, a nested shell);
* code that calls ``removexattr`` on the mark (Python's ``os.removexattr`` or the ``xattr`` module, Swift's
  ``removexattr``), named in the same command or code.

Writing the mark (``xattr -w``, ``setxattr``: empty, or forged with Gatekeeper's user-approved bit) is refused too
(the review of f7c77e5564), and code naming the mark beside any remove, delete or set verb (fail closed on the
name, LES-238). A copy that drops every extended attribute (``ditto --noextattr`` / ``--norsrc``) and a change to
Gatekeeper's own rules (``spctl --add``, ``--enable``, ``--disable``, the master switch) are flagged, never refused.
Reading the mark (``-l``, ``-p``) and removing another attribute go on.

What this can not see (stated): a copy that silently drops the mark (``cat f > g``, ``rsync`` without ``-X``, a zip
round trip) — telling it apart from an ordinary copy needs the source's attributes, which Python can not read on
macOS; the root helper's watch is the layer for it.

Usage::

    detect_quarantine_removal("terminal", {"command": "xattr -cr ~/Downloads/Tool.app"})   # -> [Finding(... critical)]
"""

from __future__ import annotations

import re
from typing import Any

from .. import shell_shapes
from ..command_line.program_runs import is_program, program_runs
from ..finding import KIND_FLAG_ONLY, Finding
from ...kernel import threat_ids
from ...kernel.linear_search import Chain

MATCHED = "gatekeeper-quarantine"
MARK = "com.apple.quarantine"
#: Code that changes the mark: any remove, delete or set verb in text that names the mark — fail closed on the
#: name (LES-238; the review of f7c77e5564: ``del xattr.xattr(p)[mark]``, ``xattr.xattr(p).remove(mark)``,
#: ``os.setxattr(p, mark, forged)`` all passed a list of known calls).
_CHANGES_IN_CODE = re.compile(r"\b(?:removexattr|setxattr|remove|del|pop|set|write|clear)\b", re.IGNORECASE)
#: Gatekeeper's own rules changed (``spctl --add`` an exception, ``--enable``/``--disable`` a rule, the master switch):
#: flagged, never refused (the person's own tool use; a VM run proves Gatekeeper's response).
_SPCTL_CHANGES = frozenset({"--add", "--enable", "--disable", "--master-disable", "--global-disable", "--remove"})
_DROPS_ATTRIBUTES = frozenset({"--noextattr", "--norsrc"})
TITLE = "Would take a downloaded file's quarantine mark off (Gatekeeper would not check it)"
ADVICE = ("macOS checks a downloaded app's signature only while it carries com.apple.quarantine; open it yourself and "
          "let Gatekeeper ask, or remove the mark in your own terminal if you trust it.")


def _flags(arguments: list[str]) -> set[str]:
    return {letter for word in arguments if word.startswith("-") and not word.startswith("--") for letter in word[1:]}


def _removes_mark(command: str) -> str:
    """How *command* takes the mark off ("" when it does not)."""
    for word, arguments, _ in program_runs(command):
        if is_program(word, "xattr"):
            flags = _flags(arguments)
            if "c" in flags:
                return "xattr -c"
            if "d" in flags and MARK in arguments:
                return f"xattr -d {MARK}"
            if "w" in flags and MARK in arguments:   # an empty or forged mark (the user-approved bit): no check either
                return f"xattr -w {MARK}"
    if MARK in command and not _only_reads_or_prints(command) and (
            _CHANGES_IN_CODE.search(command.replace(MARK, "")) or _XATTR_IN_TEXT.search(command)):
        return f"code that changes {MARK}"
    return ""


#: Programs that only read or count text: a search naming the mark is normal work (the manager before the release).
_READS_ONLY = frozenset({"rg", "grep", "egrep", "fgrep", "ag", "ack", "head", "tail", "wc", "sort", "uniq", "cut", "less",
                         "more", "cat", "nl", "tr"})
_GIT_READS = frozenset({"grep", "log", "show", "diff", "blame"})
#: An ``xattr`` change spelled out as text a shell will run (an echo of the xattr delete, piped into a shell).
_XATTR_IN_TEXT = Chain(r"\bxattr\b", r"[^|;&\n]", r"\s-\w*[dcw]", flags=re.IGNORECASE)


def _only_reads_or_prints(command: str) -> bool:
    """Whether every program *command* runs only reads text or prints it to the terminal: a search (rg, grep, ag,
    git grep…) or an ``echo`` / ``printf`` not written into a file. Such a command can not change the mark, so the
    name-based fallback is not applied to it (it is to everything else, fail closed, LES-238)."""
    runs = list(program_runs(command))
    if not runs:
        return False
    for word, arguments, _ in runs:
        name = word.rsplit("/", 1)[-1].lower()
        plain = [each for each in arguments if not each.startswith("-")]
        if name in _READS_ONLY or (name == "git" and plain[:1] and plain[0] in _GIT_READS):
            continue
        if name in ("echo", "printf") and not re.search(r"(?<![<&0-9])>", command):
            continue
        return False
    return True


def _changes_gatekeeper(command: str) -> str:
    for word, arguments, _ in program_runs(command):
        if is_program(word, "spctl") and _SPCTL_CHANGES & set(arguments):
            return "spctl " + " ".join(sorted(_SPCTL_CHANGES & set(arguments)))
    return ""


def _drops_attributes(command: str) -> str:
    for word, arguments, _ in program_runs(command):
        if is_program(word, "ditto") and _DROPS_ATTRIBUTES & set(arguments):
            return "ditto " + " ".join(sorted(_DROPS_ATTRIBUTES & set(arguments)))
    return ""


def detect_quarantine_removal(tool_name: str, args: Any) -> list[Finding]:
    """One finding when a call takes the quarantine mark off (critical, refused in Block mode) or copies with every
    extended attribute dropped (medium, flag-only)."""
    tool = (tool_name or "").strip().lower()
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True) or ""
    if not command:
        return []
    how = _removes_mark(command)
    if how:
        return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="critical",
                        title=TITLE, advice=ADVICE, tool_name=tool, matched=MATCHED, evidence=how, confirmed=False,
                        source="custom", fields={})]
    dropped = _drops_attributes(command) or _changes_gatekeeper(command)
    if dropped:
        return [Finding(identifier=threat_ids.fileaccess_identifier(tool, MATCHED), category="escalation", severity="medium",
                        title="A copy that drops every extended attribute, the quarantine mark too", advice=ADVICE,
                        tool_name=tool, matched=MATCHED, evidence=dropped, confirmed=False, source="custom",
                        kind=KIND_FLAG_ONLY, fields={})]
    return []


__all__ = ["MATCHED", "detect_quarantine_removal"]
