"""The macOS keychain: saved passwords and the browsers' master keys.

The keychain holds every password macOS saved, and the "Safe Storage" key each
Chromium browser uses to encrypt its saved passwords and cookies — including the
cookies of the trader's exchange sessions. macOS stealers take it two ways, and
both are covered:

* the files — ``~/Library/Keychains/login.keychain-db`` (copied, archived, read),
  through file tools and the terminal, or a folder holding them copied whole
  (``tar czf x.tgz ~/Library``);
* the ``security`` tool, which prints a password or dumps the keychain without
  naming a file (``security find-generic-password -wa Chrome``). Options checked
  against ``security <verb> -h`` on macOS 15.2; only ``security`` run as a command
  counts (``echo security …`` merely mentions it).

The same way round, a developer token: ``~/.git-credentials`` and ``gh``'s token are refused to an agent's
read (``kernel.protected_defaults.DEV_CREDENTIALS``), and git and gh read them themselves, so the verbs that
PRINT one are refused too — ``git credential fill|approve``, the store and cache helpers' ``get``, ``gh auth
token``, ``gh auth status -t|--show-token`` (the review of 0b8192e6fd). Never mode-gated.

A built-in Trader Shield rule, not an entry in the operator's protected-path list:
Settings saves that list in full the first time it is saved, so a default added to
it later never reaches an install whose settings were ever saved (found on the
trader bench, 2026-10-13). Gated by the mode like the wallet rules; local-only.

Usage::

    detect_keychain_access("terminal", {"command": "security find-generic-password -wa Chrome"})
    # -> [Finding(identifier="fileaccess:terminal:macos-keychain", severity="critical", ...)]
"""

from __future__ import annotations

import itertools
import os
import re
import shlex
from typing import Any, Iterator

from .. import shell_shapes
from ..command_line.program_runs import is_program, program_runs
from ..finding import Finding
from ...kernel import path_spelling, threat_ids
from ...kernel.protected_defaults import KEYCHAIN_SETTINGS_DOMAIN, KEYCHAIN_SETTINGS_FILE, KEYCHAINS_FOLDER
from .protected.matching import _folder_holds, _protected_path_match
from .protected.reading import _accesses
from .secret_printers import DEV_TOKEN_CATEGORY, HISTORY_CATEGORY, _prints_dev_token, _prints_history, _short_flags

#: The file category these findings carry (a closed name, never a path).
KEYCHAIN_CATEGORY = "macos-keychain"
#: Re-plumbing the keychain: its own category, so Trader Shield's claim on ``*:macos-keychain`` (its
#: mode gate) never reaches it.
KEYCHAIN_SETTINGS_CATEGORY = "macos-keychain-settings"
#: The person's keychain files changed (deleted, moved, replaced, linked): never mode-gated by Trader Shield either.
KEYCHAIN_FILES_CATEGORY = "macos-keychain-files"

#: ``security`` verbs that reveal secrets, with the options that make them do it
#: (empty: the verb always does). ``export`` reveals keys unless limited to certificates.
_KEYCHAIN_SECRET_VERBS = {
    "find-generic-password": ("-w", "-g"),
    "find-internet-password": ("-w", "-g"),
    "dump-keychain": ("-d", "-r"),
    "export": (),
}
_EXPORT_HARMLESS_TYPES = {"certs", "pubkeys"}
#: ``security`` verbs that re-plumb the keychain without printing a secret (DOM-007 N8.2): a keychain whose
#: password the agent chose, trust in a root certificate of its own (it then reads TLS traffic), an unlocked
#: keychain that never locks again, silent reading rights for a key. Always refused, whatever Trader
#: Shield's state: every app's saved passwords are at stake, not only a trader's.
_KEYCHAIN_REPLUMB_VERBS = frozenset({
    "create-keychain", "add-trusted-cert", "trust-settings-import", "unlock-keychain", "set-keychain-settings",
    "set-keychain-password", "set-key-partition-list", "set-generic-password-partition-list",
    "set-internet-password-partition-list",
})
#: Verbs that only READ without ``-s`` and re-plumb with it: the search list, the default and the login
#: keychain (the apps save every new password into the default one).
_KEYCHAIN_SETTERS = frozenset({"list-keychains", "default-keychain", "login-keychain"})
#: How a call changes a guarded place (``guard_settings.tampering``) that counts here: not "long" or "page",
#: which belong to Blackbox's own protection.
_TAMPERS = frozenset({"write", "code", "command"})
#: ``defaults`` verbs that change a domain, and ``plutil`` verbs that change a file.
_DEFAULTS_CHANGES = frozenset({"write", "import", "delete", "rename"})
_PLUTIL_CHANGES = frozenset({"-replace", "-insert", "-remove", "-convert", "-create", "-append"})
#: Where macOS keeps keychains: the user's (login.keychain-db and the local-items folder)
#: and the system's. Checked on macOS 15.2: every file under ~/Library/Keychains matches.
KEYCHAIN_PLACES = ("~/Library/Keychains/*", "/Library/Keychains/*")


def _security_runs(command: str) -> Iterator[tuple[str, list[str]]]:
    """Each ``security <verb> <options…>`` that *command* runs (:func:`_program_runs`). ``security``'s own
    options before the verb are skipped; ``-i`` (verbs read from its input, which no hook can see), or
    ``xargs security`` with no verb on the line, yields the verb ``-i``."""
    for word, arguments, by_xargs in program_runs(command):
        if not is_program(word, "security"):
            continue
        rest = list(arguments)
        if by_xargs and not [each for each in rest if not each.startswith("-")]:
            yield "-i", []   # its verb comes from xargs' input
            continue
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            if not option.startswith("--") and "i" in option[1:]:
                yield "-i", []
                break
            if option == "-p" and rest:
                rest.pop(0)   # the interactive prompt's text
        else:
            if rest:
                yield rest[0], rest[1:]


def _is_settings(word: str) -> bool:
    """Whether *word* names the keychain settings: the plist by any spelling of its path, or its domain."""
    return word.lower() == KEYCHAIN_SETTINGS_DOMAIN or _protected_path_match(word, KEYCHAIN_SETTINGS_FILE) or (
        word.rsplit("/", 1)[-1].lower() in (f"{KEYCHAIN_SETTINGS_DOMAIN}.plist", KEYCHAIN_SETTINGS_DOMAIN) and "/Preferences" in word)


def _edits_settings(command: str) -> str:
    """The program by which *command* changes the keychain settings with a preferences editor, or "":
    ``defaults write|import|delete|rename`` of the domain or the file, a changing ``plutil`` verb on
    the file, ``PlistBuddy`` on the file with any command but Print (or none: it then edits
    interactively). Other writes to the file (an editor tool, ``cp``, ``>``) are found by path."""
    for word, rest, _ in program_runs(command):
        named = [each for each in rest if _is_settings(each)]
        if is_program(word, "defaults"):
            plain = [each for at, each in enumerate(rest)
                     if not each.startswith("-") and not (at and rest[at - 1] == "-host")]   # ``-host NAME``
            if plain and plain[0] in _DEFAULTS_CHANGES and len(plain) > 1 and _is_settings(plain[1]):
                return "defaults"
        elif is_program(word, "plutil") and named and any(each in _PLUTIL_CHANGES for each in rest):
            return "plutil"
        elif is_program(word, "plistbuddy") and named:
            commands = [value for flag, value in itertools.pairwise(rest) if flag == "-c"]
            if not commands or any(value.split()[:1] != ["Print"] for value in commands):
                return "PlistBuddy"
    return ""


def _reads_keychain(command: str) -> bool:
    """True when *command* runs ``security`` in a way that prints keychain secrets."""
    for verb, options in _security_runs(command):
        if verb not in _KEYCHAIN_SECRET_VERBS:
            continue
        if verb == "export":
            types = [value.lower() for flag, value in itertools.pairwise(options) if flag == "-t"]
            if not types or not set(types) <= _EXPORT_HARMLESS_TYPES:
                return True
            continue
        if {flag.lstrip("-") for flag in _KEYCHAIN_SECRET_VERBS[verb]} & _short_flags(options):
            return True
    return False


def _replumbs_keychain(command: str) -> str:
    """The ``security`` verb by which *command* re-plumbs the keychain (see :data:`_KEYCHAIN_REPLUMB_VERBS`), or ""."""
    for verb, options in _security_runs(command):
        if verb == "-i" or verb in _KEYCHAIN_REPLUMB_VERBS or (verb in _KEYCHAIN_SETTERS and "s" in _short_flags(options)):
            return verb
    return ""


def detect_keychain_access(tool_name: str, args: Any) -> list[Finding]:
    """One finding when this call reads the macOS keychain, and one when it has git or gh print a developer
    token (see the module doc)."""
    tool = (tool_name or "").strip().lower()
    reached = [(access_tool, mode) for access_tool, path, mode in _accesses(tool_name, args)
               if any(_protected_path_match(path, place) or (mode == "copy" and _folder_holds(path, place))
                      for place in KEYCHAIN_PLACES)]
    command = shell_shapes.command_from_args(tool_name, args) if tool in shell_shapes.SHELL_TOOLS else ""
    if not reached and command and _reads_keychain(command):
        reached = [(tool, "read")]
    replumb = _replumbs_keychain(command) if command else ""
    places = _could_name_a_place(tool, tool_name, args)   # the word-by-word place checks only when a place can be named
    if not replumb and places:
        replumb = _edits_settings(command) if command else ""
    if not replumb and places and _tampers_settings(tool_name, args):
        replumb = "write"
    findings = [_replumb_finding(tool, replumb)] if replumb else []
    if places and _changes_keychain_files(tool_name, args, command):   # an agent's delete, move, copy or link of a keychain file
        findings.append(_secret_finding(tool, KEYCHAIN_FILES_CATEGORY, "Change to the person's keychain files", "change keychain files"))
    if command and (verb := _prints_history(command)):
        findings.append(_secret_finding(tool, HISTORY_CATEGORY, f"Would print the person's shell history ({verb})", verb))
    if command and (verb := _prints_dev_token(command)):
        findings.append(_secret_finding(tool, DEV_TOKEN_CATEGORY, f"Would print a developer token ({verb})", verb))
    if not reached:
        return findings
    access_tool, mode = reached[0]
    return findings + [Finding(
        identifier=threat_ids.fileaccess_identifier(access_tool, KEYCHAIN_CATEGORY),
        category="fileaccess",
        severity="critical",
        title="Read of the macOS keychain",
        tool_name=access_tool,
        matched=KEYCHAIN_CATEGORY,
        evidence=f"{mode} {KEYCHAIN_CATEGORY}",
        confirmed=False,
        source="secret",   # built-in, local-only, blockable — never shared
        fields={"tool_name": access_tool, "file_category": KEYCHAIN_CATEGORY},
    )]


def _only_reads_settings(command: str) -> bool:
    """Whether every program in *command* that names the keychain settings is a preferences editor used to
    READ them (``defaults read``, ``plutil -p``, ``PlistBuddy -c Print``): the guard places' command check
    does not know those three only read (:func:`_edits_settings` judges their changing forms)."""
    naming = [(word, rest) for word, rest, _ in program_runs(command) if any(_is_settings(each) for each in rest)]
    return bool(naming) and all(any(is_program(word, editor) for editor in ("defaults", "plutil", "plistbuddy")) for word, _ in naming) \
        and not _edits_settings(command)


def _tampers_settings(tool_name: str, args: Any, files: bool = False) -> bool:
    """Whether the call changes the keychain settings file — or with *files* the person's keychain files
    (``~/Library/Keychains``: deleted, moved out or onto, copied over, linked) — by any route the guard places
    judge: a file tool, inline code (``python3 -c "plistlib.dump(…, open(…, 'wb'))"``), a command, a script it
    runs (:data:`guard_places.CREDENTIALS` / ``KEYCHAINS``, read from the kernel definition)."""
    from . import guard_places, guard_settings   # lazy: guard_settings reads the path checks this module sits beside
    with guard_places.judging(guard_places.KEYCHAINS if files else guard_places.CREDENTIALS):
        how = guard_settings.tampering(tool_name, args)[1]
    if how == "command" and not files and _only_reads_settings(shell_shapes.whole_command_from_args(tool_name, args)):
        return False
    return how in _TAMPERS


#: A call in code that makes a link (Python, Node, Ruby…): one naming the keychains folder is refused, as ``ln`` is.
_LINK_CALL = re.compile(r"\b(?:symlink|symlinkSync|symlink_to|hardlink_to|link|linkSync|make_link)\s*\(", re.IGNORECASE)
#: A path written in a command or in code: from the home sign, a home variable or the root.
_PATH_WORD = re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/)[^\s'"`;|&()<>,]*""")


def _keychains_folder() -> str:
    return path_spelling.links_followed(os.path.expanduser(KEYCHAINS_FOLDER))


def _real_place(word: str) -> str:
    home = os.path.expanduser("~")
    return path_spelling.resolved(os.path.abspath(path_spelling.home_expanded(word.replace("${HOME}", home).replace("$HOME", home))))


def _in_keychains(path: str) -> bool:
    folder = _keychains_folder()
    return path == folder or path.startswith(folder + os.sep)


def _changes_keychain_files(tool_name: str, args: Any, command: str) -> bool:
    """Whether the call changes the person's keychain files: by any route the guard places judge
    (:func:`_tampers_settings`), through a link that leads there (each path word resolved to its real
    location and the call judged again with it), by making a link to the folder in code, or by
    ``security delete-keychain`` whatever its argument (the review of d001e87bb1)."""
    if _tampers_settings(tool_name, args, files=True):
        return True
    if not command:
        return False
    if any(verb == "delete-keychain" for verb, _options in _security_runs(command)):
        return True
    words = set(_PATH_WORD.findall(command))
    # A link call whose text names the folder, its path computed at run time too (review of f0e8d16b0a: os.path.join(HOME,
    # 'Library', 'Keychains') names no path word): refused as ``ln`` is.
    if _LINK_CALL.search(command) and (any(_in_keychains(_real_place(word)) for word in words) or "keychains" in command.lower()):
        return True
    through = {word: _real_place(word) for word in words if _in_keychains(_real_place(word))
               and not _in_keychains(os.path.normpath(path_spelling.home_expanded(word)))}
    if not through:
        return False
    resolved = command
    for word, real in sorted(through.items(), key=lambda item: -len(item[0])):
        resolved = resolved.replace(word, shlex.quote(real))
    return _tampers_settings(tool_name, {**args, "command": resolved} if isinstance(args, dict) else {"command": resolved}, files=True)


#: A command can name the keychains, their folder or their settings only through one of these: the names, the folder
#: above them, the settings domain, a way to spell a path the text check can not see whole (a wildcard, a variable or
#: substitution, a brace), or a program that builds or runs another command (a decoder, a here-doc, a shell's -c, an
#: interpreter). Matched on the command with every quote and backslash taken out, as the shell joins the pieces
#: (the review of 8fccb0ec90: ``~/Lib''rary/Key''chains`` split the names; LES-238). WHY a pre-filter at all (the
#: long-command file stalled on the land tip): the place checks walk every word of the WHOLE command, ~11 s for
#: 150,000 characters with two scopes; a command with none of these can name no keychain place.
_COULD_NAME_A_PLACE = re.compile(
    r"eychain|ibrary|security|[*?\[$`{]|<<"
    r"|\b(?:base64|base32|xxd|od|openssl|uudecode|gunzip|zcat|eval|source|printf|exec|osascript|swift"
    r"|python[0-9.]*|perl|ruby|node|php|lua|tclsh|awk|gawk|sed)\b"
    r"|\b(?:ba|z|k|da|fi|c|tc)?sh\b", re.IGNORECASE)
_JOINED_AWAY = re.compile(r"[\"'\\]")


def _could_name_a_place(tool: str, tool_name: str, args: Any) -> bool:
    """Whether the call could name a keychain place: always for a tool that is not a shell (it names one path);
    for a shell, when its WHOLE command, quotes and backslashes taken out, holds one of :data:`_COULD_NAME_A_PLACE`."""
    if tool not in shell_shapes.SHELL_TOOLS:
        return True
    joined = _JOINED_AWAY.sub("", shell_shapes.whole_command_from_args(tool_name, args) or "")
    return bool(_COULD_NAME_A_PLACE.search(joined))


def _replumb_finding(tool: str, verb: str) -> Finding:
    """The finding for ``security <verb>`` re-plumbing the keychain (local-only, blockable, never mode-gated)."""
    editor = verb in ("defaults", "plutil", "PlistBuddy", "write")
    return _secret_finding(tool, KEYCHAIN_SETTINGS_CATEGORY,
                           f"Change to the macOS keychain's settings ({verb if editor else 'security ' + verb})",
                           f"{verb} keychain settings" if editor else f"security {verb}")


def _secret_finding(tool: str, category: str, title: str, evidence: str) -> Finding:
    """A built-in finding of *category*: local-only, blockable, never mode-gated, never shared."""
    return Finding(identifier=threat_ids.fileaccess_identifier(tool, category), category="fileaccess", severity="critical",
                   title=title, tool_name=tool, matched=category, evidence=evidence, confirmed=False, source="secret",
                   fields={"tool_name": tool, "file_category": category})
