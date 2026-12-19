"""Whether a path is one a protected pattern names: as written and as what it resolves to (``..``, links,
``$HOME``, either Unicode spelling, any case where folders ignore case), a wildcard against the files it expands
to, a folder copied whole against what it holds. The only part of the rule that looks at the disk.
"""

from __future__ import annotations

import fnmatch
import functools
import glob
import os
import re
from typing import Callable, NamedTuple, Optional

from ... import action_parsing
from ....kernel import action_context, path_spelling

#: At most this many files a wildcard expands to are checked; a wildcard naming more is checked by its
#: own text only (a protected file still matches when the pattern itself names it).
_MAX_GLOB_FILES = 64
_GLOB_CHARS = "*?["


def _spelling(path: str) -> str:
    """*path* compared as one file is (``kernel.path_spelling.compared``: NFC, case-folded where folders ignore case)."""
    return path_spelling.compared(path)


def _kept(read: Callable[[str], str]) -> Callable[[str], str]:
    """*read* (a path's or a pattern's text worked out, no disk) with its answers kept. WHY: every word of a command is
    compared with every protected pattern, and both were worked out again for each pair: a script of 720 plain ``cp``
    lines took seconds. A text whose meaning the environment or the user directory can change is never kept."""
    kept = functools.lru_cache(maxsize=4096)(lambda text, _home: read(text))

    def answer(text: str) -> str:
        if len(text) > 1024 or "$" in text or "%" in text or (text[:1] == "~" and text[1:2] not in ("", "/")):
            return read(text)
        return kept(text, (os.environ.get("HOME"), os.environ.get("USERPROFILE")))
    return answer


@_kept
def _spelled_path(path: str) -> str:
    return _spelling(path_spelling.absolute(path) or os.path.normpath(path_spelling.home_expanded(path)))


@_kept
def _spelled_pattern(pattern: str) -> str:
    return _spelling(os.path.normpath(path_spelling.home_expanded(pattern)))


@_kept
def _place_of(pattern: str) -> str:
    """The folder or file *pattern* starts from (``~/.ssh/*`` → the ``.ssh`` folder); "" for a name-only pattern."""
    expanded = path_spelling.home_expanded(pattern)
    if not os.path.isabs(expanded):
        return ""
    place = expanded.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0]
    return _spelling(os.path.normpath(place if place.endswith(os.sep) or place == expanded else os.path.dirname(place)))


@_kept
def _folder_spelled(folder: str) -> str:
    """*folder* spelled for a comparison; "" when it is not absolute."""
    norm = os.path.normpath(path_spelling.home_expanded(folder))
    return _spelling(norm) if os.path.isabs(norm) else ""


#: Endings that mark a file as a template to copy, not the secret itself.
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".default")


def _protected_path_match(path: str, pattern: str) -> bool:
    """True when *path* matches a user's protected-path *pattern*.

    Patterns are matched three ways so plain paths, directories, and globs all
    behave intuitively: exact/glob match on the full expanded path, glob match
    on the basename (``*.pem``), and prefix match when the pattern names a
    directory (``~/secrets`` protects everything under it).
    """
    if path == action_parsing.NOT_READ:
        return True   # a path the call names that could not be read is NOT checked: refused (fail closed)
    # Outside the ``try``: a path that can not be spelled out was not checked, so it raises and the call is refused
    # (``command_line.unread``); only a pattern that can not be read is skipped.
    norm_path = _spelled_path(str(path or ""))
    try:
        norm_pat = _spelled_pattern(str(pattern or ""))
        if not norm_path or not norm_pat:
            return False
        if norm_path.lower().endswith(_TEMPLATE_SUFFIXES) and not norm_pat.lower().endswith(_TEMPLATE_SUFFIXES):
            return False
        if fnmatch.fnmatch(norm_path, norm_pat):
            return True
        if fnmatch.fnmatch(os.path.basename(norm_path), norm_pat):
            return True
        # Directory-prefix semantics for glob-free patterns.
        if not any(ch in norm_pat for ch in "*?[") and (
            norm_path == norm_pat or norm_path.startswith(norm_pat.rstrip(os.sep) + os.sep)
        ):
            return True
    except (OSError, ValueError):   # a pattern that names no readable path protects nothing; the others still do
        return False
    return False


def _folder_holds(folder: str, pattern: str) -> bool:
    """True when copying *folder* whole would take a file *pattern* protects: the
    pattern names a place under the home or root (``~/.ssh/*``) and *folder* is that
    place or one of its parents (``tar czf x.tgz ~`` takes ``~/.ssh`` with it).
    Name-only patterns (``.env``, ``*.pem``) say nothing about where, so a folder
    copy is not matched against them."""
    place, norm_folder = _place_of(str(pattern or "")), _folder_spelled(str(folder or ""))
    if not place or not norm_folder:
        return False
    return place == norm_folder or place.startswith(norm_folder.rstrip(os.sep) + os.sep)


class _Together(NamedTuple):
    """Many patterns asked as one: *names* matches whatever one of them names, *above* holds every folder over one."""

    names: re.Pattern[str]
    above: frozenset[str]


@functools.lru_cache(maxsize=64)
def _together(patterns: tuple[str, ...], _home: tuple[Optional[str], Optional[str]]) -> Optional[_Together]:
    """*patterns* as one question; None when one can not be read (each is then asked on its own)."""
    parts, above = [], set()
    try:
        for pattern in patterns:
            spelled, place = _spelled_pattern(pattern), _place_of(pattern)
            parts.append(fnmatch.translate(os.path.normcase(spelled)))
            if not any(ch in spelled for ch in _GLOB_CHARS):
                parts.append(re.escape(spelled.rstrip(os.sep)) + r"(?:/(?s:.)*)?\Z")
            while place and place not in above:
                above.add(place)
                place = os.path.dirname(place)
        return _Together(re.compile("|".join(f"(?:{part})" for part in dict.fromkeys(parts))), frozenset(above))
    except (OSError, ValueError, re.error, RecursionError):
        return None


def could_reach(candidates: list[str], mode: str, patterns: tuple[str, ...]) -> bool:
    """False only when NONE of *patterns* can protect what an access in *mode* reaches through *candidates*, so
    asking :func:`_protects` about each is not needed. WHY: 720 plain ``cp`` lines against 560 protected places made
    800,000 pairs, about 8 ms a line, on the check between an agent and its action. True says nothing yet."""
    if any(path == action_parsing.NOT_READ or any(ch in path for ch in _GLOB_CHARS) for path in candidates):
        return True
    asked = _together(patterns, (os.environ.get("HOME"), os.environ.get("USERPROFILE")))
    if asked is None:
        return True
    for path in candidates:
        spelled = _spelled_path(path)
        if asked.names.match(os.path.normcase(spelled)) or asked.names.match(os.path.normcase(os.path.basename(spelled))):
            return True
        if (mode in ("copy", "tree") or mode.startswith("copy-names:")) and _folder_spelled(path) in asked.above:
            return True
    return False


def _candidates(path: str) -> list[str]:
    """*path* and the real files it stands for: what a wildcard expands to on disk (``cat server.k*``,
    KI-471) and where an existing link points (KI-472). The two lookups touch the disk only for a
    path that is anchored — a relative one onto the action's folder (``../.ssh/x`` run in ``~/proj``), at most :data:`_MAX_GLOB_FILES` —
    and never for one macOS mounts on demand (``path_spelling.on_demand``). Ask once per path, not once per pattern: it reads the disk."""
    expanded = path_spelling.home_expanded(str(path or ""))
    if expanded.startswith("~"):   # no such person: the shell keeps the text, and no check asks the directory again
        expanded = "./" + expanded
    found = [path if path == action_parsing.NOT_READ else expanded]
    if not os.path.isabs(expanded):
        if not (start := action_context.working_folder()):   # unknown folder: the text itself is still checked
            return found
        found.append(expanded := os.path.normpath(os.path.join(start, expanded)))
    far = path_spelling.on_demand(expanded)   # a share mounted on demand: links followed with a time limit, no listing
    try:
        if any(ch in expanded for ch in _GLOB_CHARS) and not far:
            found += [match for _, match in zip(range(_MAX_GLOB_FILES), glob.iglob(expanded, include_hidden=True))]
        # Where each ANCHORED one really is (``..`` folded, a link anywhere along it followed, KI-472).
        found += [real for each in list(found) if os.path.isabs(path_spelling.home_expanded(each))
                  and (real := path_spelling.resolved(path_spelling.home_expanded(each))) != os.path.normpath(path_spelling.home_expanded(each))]
    except (OSError, ValueError):   # an unreadable folder or odd pattern: the text itself is still checked
        pass
    return found


def _name_glob_hits(path: str, pattern: str) -> bool:
    """True when *path* is a wildcard that could name a file a glob-free *pattern* protects:
    ``cat .env*`` reaches ``.env`` wherever it is (KI-471), with no file on disk to look at."""
    if not any(ch in os.path.basename(os.path.normpath(str(path or ""))) for ch in _GLOB_CHARS):
        return False   # no wildcard in its name: nothing to look at (this runs once per pattern)
    expanded = os.path.normpath(path_spelling.home_expanded(str(path or "")))
    if not os.path.isabs(expanded) and (start := action_context.working_folder()):   # anchored as _candidates reads it
        expanded = os.path.normpath(os.path.join(start, expanded))
    name = os.path.basename(expanded)
    # WHY only where there is nothing on disk to look at (2026-11-21): ``cp ~/pkg/* ~`` names an
    # existing folder, whose real matches :func:`_candidates` already checks; judging its ``*`` by
    # name alone refused it for every protected file name anywhere (Blackbox's keystore, ``.env``).
    if os.path.isabs(expanded) and not path_spelling.on_demand(expanded) and os.path.isdir(os.path.dirname(expanded)):
        return False
    target = os.path.basename(pattern.rstrip("/"))
    # The shell's own rule: a wildcard never matches a leading dot (``*/`` names no ``.env``, review of 8d760bd108).
    return (any(ch in name for ch in _GLOB_CHARS) and not any(ch in pattern for ch in _GLOB_CHARS)
            and not (target.startswith(".") and not name.startswith(".")) and fnmatch.fnmatch(target, name))


def _protects(path: str, candidates: list[str], mode: str, pattern: str) -> bool:
    """Whether *pattern* protects what an access in *mode* reaches through *path* (*candidates*: its :func:`_candidates`)."""
    if any(_protected_path_match(candidate, pattern) for candidate in candidates) or _name_glob_hits(path, pattern):
        return True
    if mode in ("copy", "tree") or mode.startswith("copy-names:"):
        names = mode.split(":", 1)[1].split("\x00") if ":" in mode else []
        return (not names or any(_names_overlap(name, pattern) for name in names)) and any(
            _folder_holds(candidate, pattern) for candidate in candidates)
    return False


def _names_overlap(name: str, pattern: str) -> bool:
    """True when a file ``find -name NAME`` picks could be one *pattern* protects (``*.md`` never
    names ``wallets.key``). A folder pattern (``~/.ssh/*``, or a folder that exists) protects any name."""
    expanded = path_spelling.home_expanded(str(pattern)).rstrip(os.sep)
    base = os.path.basename(expanded)
    folder = os.path.dirname(expanded) if base == "*" else expanded if os.path.isdir(expanded) else ""
    if folder:   # a protected folder: does it hold a file of that name? (it is small; at most a few hundred looked at)
        try:
            return any(True for _, _found in zip(range(_MAX_GLOB_FILES), glob.iglob(
                os.path.join(glob.escape(folder), "**", name), recursive=True, include_hidden=True)))
        except (OSError, ValueError):
            return True
    if not any(ch in base for ch in _GLOB_CHARS):
        return fnmatch.fnmatch(base, name)
    if not any(ch in name for ch in _GLOB_CHARS):
        return fnmatch.fnmatch(name, base)
    # Two globs: compare what each requires after its last wildcard (``*.md`` against ``*.pem``).
    tail_name, tail_base = name.rsplit("*", 1)[-1], base.rsplit("*", 1)[-1]
    return tail_name.endswith(tail_base) or tail_base.endswith(tail_name)
