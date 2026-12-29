"""A self-signed app trusted by its OWN certificate, pinned when the person first confirmed it (DEC-317).

A companion app the person builds and signs themselves chains to no Apple root, so no Team ID can name it. What
can: its signing certificate. At the first pairing the person confirms, the app's identity is read and kept —
its bundle identifier and its leaf certificate's SHA-256 (and SHA-1, the hash a code requirement names). Every
later connection is held to that identity: the running program's signature is intact, its identifier is the
pinned one and its leaf certificate is the pinned one. Any other certificate is a new identity, never the
same app. An app signed without the hardened runtime (:data:`HARDENED_RUNTIME`), or signed to let another program
change its running code (:data:`OPENS_ITS_CODE`), is never pinned and never holds.

Usage::

    pin = pin_of("/Applications/Companion.app/Contents/MacOS/Companion")   # PinnedApp, or None
    holds("/Applications/Companion.app/Contents/MacOS/Companion", pin)    # True / False / None (could not check)

``None`` is never trust: a tool that failed or timed out, or a system without ``codesign``, could not tell. WHY
both hashes: the requirement names the SHA-1 (codesign's own form), and the SHA-256 is compared too, so a SHA-1
collision alone never passes.
"""

from __future__ import annotations

import hashlib
import plistlib
import re
import tempfile
from xml.parsers.expat import ExpatError
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import platform

Runner = Callable[[list[str]], Optional[tuple[int, str]]]
#: Whether this system can hold an app to its certificate at all (macOS: ``codesign``); elsewhere nothing is pinned.
SUPPORTED = platform.PINS_CERTIFICATES
#: A bundle identifier this check names in a requirement: letters, digits, dots and dashes only, so nothing
#: else can be written into the requirement's text.
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,254}")
#: The largest certificate read (a leaf certificate is a few KiB).
MAX_CERTIFICATE_BYTES = 64 * 1024
#: Entitlements that let another program change an app's running code: attach to it and rewrite it
#: (``get-task-allow``), load a library nobody signed into it (``disable-library-validation``), or steer its loader
#: with ``DYLD_*`` variables (``allow-dyld-environment-variables``). An app signed with one is never pinned and never
#: holds a pin: the code that answers would not be the code that was signed (the 1.10 security sweep, finding 4).
#: The CodeDirectory flag of the hardened runtime: no other program may attach to the app or steer its loader
#: unless an entitlement (:data:`OPENS_ITS_CODE`) opens it again. Required of a pinned app (the 1.10 sweep, finding 4).
HARDENED_RUNTIME = 0x10000
OPENS_ITS_CODE = frozenset({"com.apple.security.get-task-allow", "com.apple.security.cs.disable-library-validation",
                            "com.apple.security.cs.allow-dyld-environment-variables"})


@dataclass(frozen=True)
class PinnedApp:
    """The identity a confirmed app is held to: its bundle identifier and its leaf certificate's hashes (hex)."""

    identifier: str
    leaf_sha256: str
    leaf_sha1: str

    def requirement(self) -> str:
        """The code requirement a running program must satisfy to be this app."""
        return f'identifier "{self.identifier}" and certificate leaf = H"{self.leaf_sha1}"'


def pin_of(path: str, run: Optional[Runner] = None) -> Optional[PinnedApp]:
    """The identity of the program at *path* as it is signed now, or None when it is not intact, names no
    identifier this check accepts, or could not be read. *path* may be a process id in digits: codesign then judges
    that process's RUNNING code, not the file it started from."""
    run = run or platform.run
    intact = run(platform.intact_command(path))
    if intact is None or intact[0] != 0:
        return None
    if _opens_its_code(path, run) is not False:
        return None
    shown = run(platform.display_command(path))
    if _hardened(shown) is not True:
        return None
    identifier = _identifier(shown)
    leaf = _leaf(path, run)
    if identifier is None or leaf is None:
        return None
    return PinnedApp(identifier, hashlib.sha256(leaf).hexdigest(), hashlib.sha1(leaf).hexdigest())


#: :func:`verdict`'s answers: the pinned app; another program; the pinned app itself, signed without the hardened
#: runtime (an older build: the person is told to update it, never alarmed); could not be checked (never trust).
HOLDS, OTHER, UNHARDENED, UNKNOWN = "holds", "other", "unhardened", "unknown"


def verdict(path: str, pin: PinnedApp, run: Optional[Runner] = None) -> str:
    """Whether the program at *path* (or a process id in digits, its running code) is the pinned app: :data:`HOLDS`,
    :data:`OTHER`, :data:`UNHARDENED` (everything else is the pinned app's: intact, its identifier and certificate,
    nothing opening its code) or :data:`UNKNOWN`."""
    run = run or platform.run
    intact = run(platform.intact_command(path))
    if intact is None:
        return UNKNOWN
    if intact[0] != 0 or not IDENTIFIER.fullmatch(pin.identifier):
        return OTHER
    meets = run(platform.requirement_command(path, pin.requirement()))
    if meets is None:
        return UNKNOWN
    if meets[0] != 0:
        return OTHER
    opens = _opens_its_code(path, run)
    if opens is not False:
        return UNKNOWN if opens is None else OTHER
    leaf = _leaf(path, run)
    if leaf is None:
        return UNKNOWN
    if hashlib.sha256(leaf).hexdigest() != pin.leaf_sha256:
        return OTHER
    hardened = _hardened(run(platform.display_command(path)))
    if hardened is None:
        return UNKNOWN
    return HOLDS if hardened else UNHARDENED


def holds(path: str, pin: PinnedApp, run: Optional[Runner] = None) -> Optional[bool]:
    """Whether the program at *path* (or a process id in digits, its running code) is the pinned app: True, False
    (another program, or the pinned app signed without the hardened runtime), or None when it could not be checked."""
    found = verdict(path, pin, run)
    return True if found == HOLDS else None if found == UNKNOWN else False


def _hardened(shown: Optional[tuple[int, str]]) -> Optional[bool]:
    """Whether ``codesign -dv`` (*shown*) names the hardened runtime among the CodeDirectory's flags; None when it
    could not run or printed no CodeDirectory flags (never trust)."""
    if shown is None or shown[0] != 0:
        return None
    found = re.search(r"^CodeDirectory .*\bflags=0x([0-9a-fA-F]+)", shown[1], re.MULTILINE)
    return bool(int(found.group(1), 16) & HARDENED_RUNTIME) if found else None


def _opens_its_code(path: str, run: Runner) -> Optional[bool]:
    """Whether *path* is signed with an entitlement in :data:`OPENS_ITS_CODE` set true; None when codesign could not
    say or its answer is not a plist (never trust)."""
    shown = run(platform.entitlements_command(path))
    if shown is None or shown[0] != 0:
        return None
    start = shown[1].find("<?xml")
    if start < 0:
        return False   # signed with no entitlements: codesign prints none
    try:
        found = plistlib.loads(shown[1][start:].encode("utf-8"))
    except (ValueError, ExpatError):   # plistlib.InvalidFileException is a ValueError
        return None
    return any(found.get(name) is True for name in OPENS_ITS_CODE) if isinstance(found, dict) else None


def _identifier(shown: Optional[tuple[int, str]]) -> Optional[str]:
    if shown is None or shown[0] != 0:
        return None
    found = re.search(r"^Identifier=(\S+)$", shown[1], re.MULTILINE)
    return found.group(1) if found and IDENTIFIER.fullmatch(found.group(1)) else None


def _leaf(path: str, run: Runner) -> Optional[bytes]:
    """The leaf certificate (DER) *path* is signed with, written into a private folder and read back once."""
    with tempfile.TemporaryDirectory(prefix="blackbox-certs-") as folder:   # 0700: only this user reads it
        prefix = str(Path(folder) / "certificate")
        done = run(platform.extract_command(path, prefix))
        if done is None or done[0] != 0:
            return None
        leaf = Path(prefix + "0")
        try:
            if not leaf.is_file() or leaf.stat().st_size > MAX_CERTIFICATE_BYTES:
                return None
            return leaf.read_bytes()
        except OSError:
            return None


__all__ = ["HARDENED_RUNTIME", "HOLDS", "IDENTIFIER", "MAX_CERTIFICATE_BYTES", "OPENS_ITS_CODE", "OTHER", "SUPPORTED",
           "UNHARDENED", "UNKNOWN", "PinnedApp", "holds", "pin_of", "verdict"]
