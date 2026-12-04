"""The content fingerprint of a plugin tree — how an installed copy is known to be current.

A copy is current when it holds the same files with the same bytes as its source; nothing else
says so. WHY not file dates or the version (found on a packaged install, 2026-12-04): a packaged
engine's files carry their COMMIT time, which is older than the install it replaces, and the
version does not change between commits — so a code-only update read as "not stale" and an
agent's home kept running the old engine.

The fingerprint is a SHA-256 over every shipped file's relative path and content, in sorted
order. A tree is described as :class:`Part` s (a folder, the ``shutil.copytree`` ignore rule that
decides what ships, and where it lands in the copy), so a source and the copy made from it are
walked by the same rule and give the same value.

Usage::

    from . import copy_fingerprint
    parts = [copy_fingerprint.Part(source, ignore)]
    wanted = copy_fingerprint.remembered(parts)          # hashed once per unchanged tree
    copy_fingerprint.record(dest, copy_fingerprint.content(installed_parts))
    stale = copy_fingerprint.recorded(dest) != wanted
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Sequence

#: The file an installed copy keeps its fingerprint in (written by the copy, read by the staleness check).
MARKER = ".blackbox-content-fingerprint"
_READ_CHUNK = 1 << 20

Ignore = Callable[[str, list[str]], list[str]]


@dataclass(frozen=True)
class Part:
    """One folder of a tree: *root* on disk, the copy's *ignore* rule, the *prefix* its files
    get in the copy (``"_openclaw/"``), and the top-level names left out (*skip_top*: the copy's
    own marker files, a sub-folder another part describes)."""

    root: Path
    ignore: Ignore
    prefix: str = ""
    skip_top: frozenset[str] = frozenset()


def _files(part: Part) -> Iterator[tuple[str, Path]]:
    """Every shipped file of *part* as ``(path in the copy, path on disk)``, sorted."""
    # followlinks: copytree copies what a link points at, so the walk reads it too.
    for folder, dirs, names in os.walk(part.root, followlinks=True):
        ignored = set(part.ignore(folder, dirs + names))
        if Path(folder) == part.root:
            ignored |= part.skip_top
        dirs[:] = sorted(name for name in dirs if name not in ignored)
        for name in sorted(names):
            if name not in ignored:
                path = Path(folder) / name
                yield part.prefix + path.relative_to(part.root).as_posix(), path


def content(parts: Sequence[Part]) -> str:
    """The fingerprint of the tree *parts* describe: every file is read. Raises ``OSError`` when
    one can not be (a tree that was not read has no fingerprint)."""
    total = hashlib.sha256()
    for name, path in sorted(entry for part in parts for entry in _files(part)):
        one = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(_READ_CHUNK), b""):
                one.update(chunk)
        total.update(name.encode("utf-8", "surrogateescape") + b"\0" + one.digest())
    return total.hexdigest()


def _shape(parts: Sequence[Part]) -> tuple:
    """What a tree looks like without reading it: each file's name, size and change time."""
    shape = []
    for name, path in (entry for part in parts for entry in _files(part)):
        stat = path.stat()
        shape.append((name, stat.st_size, stat.st_mtime_ns))
    return tuple(sorted(shape))


#: root folders → (shape, fingerprint): the last fingerprint of each tree this process read.
_REMEMBERED: dict[tuple[str, ...], tuple[tuple, str]] = {}


def remembered(parts: Sequence[Part]) -> str:
    """:func:`content`, read again only when a file's name, size or change time differs from
    the last read in this process — for a check that runs often (every attach sweep). A caller
    that must be certain (an explicit refresh) calls :func:`content`."""
    key = tuple(str(part.root) for part in parts)
    shape = _shape(parts)
    known = _REMEMBERED.get(key)
    if known is None or known[0] != shape:
        known = _REMEMBERED[key] = (shape, content(parts))
    return known[1]


def record(dest: Path, fingerprint: str) -> None:
    """Write *fingerprint* into the copy at *dest*."""
    (dest / MARKER).write_text(fingerprint, encoding="utf-8")


def recorded(dest: Path) -> str:
    """The fingerprint the copy at *dest* was made with; ``""`` when it has none (a copy made
    before fingerprints, or by another installer) — never equal to a real one."""
    try:
        return (dest / MARKER).read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeDecodeError):
        return ""
