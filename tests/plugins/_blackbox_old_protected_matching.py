"""The protected-path matcher as it was before its cost was cut (detection/paths/protected/matching.py at c782ef19bb),
frozen: tests prove the new one gives the same answers. Never changed, never imported by the plugin."""


from __future__ import annotations

import fnmatch
import glob
import os

from plugins.blackbox.detection import action_parsing
from plugins.blackbox.kernel import action_context, path_spelling

#: At most this many files a wildcard expands to are checked; a wildcard naming more is checked by its
#: own text only (a protected file still matches when the pattern itself names it).
_MAX_GLOB_FILES = 64
_GLOB_CHARS = "*?["


def _spelling(path: str) -> str:
    """*path* compared as one file is (``kernel.path_spelling.compared``: NFC, case-folded where folders ignore case)."""
    return path_spelling.compared(path)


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
    try:
        norm_path = _spelling(path_spelling.absolute(str(path or "")) or os.path.normpath(os.path.expanduser(str(path or ""))))
        norm_pat = _spelling(os.path.normpath(os.path.expanduser(str(pattern or ""))))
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
    except Exception:  # pragma: no cover - fail open
        return False
    return False


def _folder_holds(folder: str, pattern: str) -> bool:
    """True when copying *folder* whole would take a file *pattern* protects: the
    pattern names a place under the home or root (``~/.ssh/*``) and *folder* is that
    place or one of its parents (``tar czf x.tgz ~`` takes ``~/.ssh`` with it).
    Name-only patterns (``.env``, ``*.pem``) say nothing about where, so a folder
    copy is not matched against them."""
    expanded = os.path.expanduser(str(pattern or ""))
    if not os.path.isabs(expanded):
        return False
    place = expanded.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0]
    place = os.path.normpath(place if place.endswith(os.sep) or place == expanded else os.path.dirname(place))
    norm_folder = os.path.normpath(os.path.expanduser(str(folder or "")))
    if not os.path.isabs(norm_folder):
        return False
    place, norm_folder = _spelling(place), _spelling(norm_folder)
    return place == norm_folder or place.startswith(norm_folder.rstrip(os.sep) + os.sep)


def _candidates(path: str) -> list[str]:
    """*path* and the real files it stands for: what a wildcard expands to on disk (``cat server.k*``,
    KI-471) and where an existing link points (KI-472). The two lookups touch the disk only for a
    path that is anchored — a relative one onto the action's folder (``../.ssh/x`` run in ``~/proj``), at most :data:`_MAX_GLOB_FILES`."""
    found = [path]
    expanded = os.path.expanduser(str(path or ""))
    if not os.path.isabs(expanded):
        if not (start := action_context.working_folder()):   # unknown folder: the text itself is still checked
            return found
        found.append(expanded := os.path.normpath(os.path.join(start, expanded)))
    try:
        if any(ch in expanded for ch in _GLOB_CHARS):
            found += [match for _, match in zip(range(_MAX_GLOB_FILES), glob.iglob(expanded, include_hidden=True))]
        # Where each ANCHORED one really is (``..`` folded, a link anywhere along it followed, KI-472).
        found += [real for each in list(found) if os.path.isabs(os.path.expanduser(each))
                  and (real := os.path.realpath(os.path.expanduser(each))) != os.path.normpath(os.path.expanduser(each))]
    except (OSError, ValueError):   # an unreadable folder or odd pattern: the text itself is still checked
        pass
    return found


def _name_glob_hits(path: str, pattern: str) -> bool:
    """True when *path* is a wildcard that could name a file a glob-free *pattern* protects:
    ``cat .env*`` reaches ``.env`` wherever it is (KI-471), with no file on disk to look at."""
    expanded = os.path.normpath(os.path.expanduser(str(path or "")))
    if not os.path.isabs(expanded) and (start := action_context.working_folder()):   # anchored as _candidates reads it
        expanded = os.path.normpath(os.path.join(start, expanded))
    name = os.path.basename(expanded)
    # WHY only where there is nothing on disk to look at (2026-11-21): ``cp ~/pkg/* ~`` names an
    # existing folder, whose real matches :func:`_candidates` already checks; judging its ``*`` by
    # name alone refused it for every protected file name anywhere (Blackbox's keystore, ``.env``).
    if os.path.isabs(expanded) and os.path.isdir(os.path.dirname(expanded)):
        return False
    target = os.path.basename(pattern.rstrip("/"))
    # The shell's own rule: a wildcard never matches a leading dot (``*/`` names no ``.env``, review of 8d760bd108).
    return (any(ch in name for ch in _GLOB_CHARS) and not any(ch in pattern for ch in _GLOB_CHARS)
            and not (target.startswith(".") and not name.startswith(".")) and fnmatch.fnmatch(target, name))


def _protects(path: str, mode: str, pattern: str) -> bool:
    if any(_protected_path_match(candidate, pattern) for candidate in _candidates(path)) or _name_glob_hits(path, pattern):
        return True
    if mode in ("copy", "tree") or mode.startswith("copy-names:"):
        names = mode.split(":", 1)[1].split("\x00") if ":" in mode else []
        return (not names or any(_names_overlap(name, pattern) for name in names)) and any(
            _folder_holds(candidate, pattern) for candidate in _candidates(path))
    return False


def _names_overlap(name: str, pattern: str) -> bool:
    """True when a file ``find -name NAME`` picks could be one *pattern* protects (``*.md`` never
    names ``wallets.key``). A folder pattern (``~/.ssh/*``, or a folder that exists) protects any name."""
    expanded = os.path.expanduser(str(pattern)).rstrip(os.sep)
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
