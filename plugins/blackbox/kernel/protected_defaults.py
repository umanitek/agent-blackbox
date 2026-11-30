"""The protected paths Blackbox starts with: high-signal credential stores and Blackbox's own files.

Applied only when the config's ``protected_paths`` key is absent (or malformed); an explicit list,
an empty one included, wins (:mod:`.config`). Split from :mod:`.config` to keep it under the size
alarm; :mod:`.config` re-exports :data:`DEFAULT_PROTECTED_PATHS`.

Usage::

    from plugins.blackbox.kernel.config import DEFAULT_PROTECTED_PATHS
"""

from __future__ import annotations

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
    "~/.hermes/blackbox/*",   # Blackbox's own state: overrides, allowlist, consent, ledgers (review round 4)
    "~/.hermes/plugins/blackbox/*",   # the plugin code itself
)


__all__ = ["DEFAULT_PROTECTED_PATHS"]
