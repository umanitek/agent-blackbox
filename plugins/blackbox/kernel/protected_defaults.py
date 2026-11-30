"""The protected paths Blackbox starts with: high-signal credential stores and Blackbox's own files.

Applied only when the config's ``protected_paths`` key is absent (or malformed); an explicit list,
an empty one included, wins (:mod:`.config`). Split from :mod:`.config` to keep it under the size
alarm; :mod:`.config` re-exports :data:`DEFAULT_PROTECTED_PATHS`.

Usage::

    default_protected_paths()   # the generic list + Blackbox's own folders in THIS install's homes
"""

from __future__ import annotations

from pathlib import Path

from . import constants

#: Sensible out-of-the-box protected paths — high-signal credential stores an agent rarely has a
#: legitimate reason to read. Applied only when the config key is absent; an explicit (even empty) list wins.
DEFAULT_PROTECTED_PATHS: tuple[str, ...] = (
    "~/.ssh/*",          # SSH private keys
    ".env",              # environment files (any directory)
    ".env.*",            # env variants (.env.local, .env.production, ...)
    "*.pem",             # PEM-encoded keys / certificates
    "*.key",             # private key files
    "*.p12",             # PKCS#12 / PFX keystores
    "~/.aws/credentials",  # cloud credential store
)


def _from_home(path: Path) -> str:
    """*path* written from the home folder (``~/…``) when it is inside it, absolute otherwise."""
    home = Path.home()
    return "~/" + str(path.relative_to(home)) if path.is_relative_to(home) else str(path)


def default_protected_paths() -> tuple[str, ...]:
    """:data:`DEFAULT_PROTECTED_PATHS` plus Blackbox's own state (overrides, allowlist, consent,
    ledgers — review round 4) and the plugin code, in the folders THIS install uses. WHY not
    ``~/.hermes/…`` written out (FIX-0572): an engine whose home is elsewhere (``~/Library/
    Application Support/…``) showed and protected folders that did not exist, while reads of its
    real state were not refused."""
    return (*DEFAULT_PROTECTED_PATHS, _from_home(constants.blackbox_home()) + "/*",
            _from_home(constants.hermes_home() / "plugins" / "blackbox") + "/*")


__all__ = ["DEFAULT_PROTECTED_PATHS", "default_protected_paths"]
