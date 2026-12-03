"""The protected paths Blackbox starts with: high-signal credential stores and Blackbox's own files.

Applied only when the config's ``protected_paths`` key is absent (or malformed); an explicit list,
an empty one included, wins (:mod:`.config`). Split from :mod:`.config` to keep it under the size
alarm; :mod:`.config` re-exports :data:`DEFAULT_PROTECTED_PATHS`.

Usage::

    default_protected_paths()   # the generic list + Blackbox's own folders in THIS install's homes
"""

from __future__ import annotations

import fnmatch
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


#: The home-anchored secrets EVERY agent sandbox closes to reads and writes, whatever File Shield's
#: list says (owner decision D-3, 2026-12-03; FIX-0621): the standard SSH private key names and the AWS
#: credentials file. WHY these and not the whole default list: inside the sandbox ``ssh`` / ``git``
#: still authenticate through the person's ssh-agent (its socket, not the key file), and a project's
#: own ``.env`` and test keys stay readable to its dev server and tests — the hooks still refuse an
#: agent's own read of those. This closes a read the hooks can not see: a path computed while the
#: command runs (``cat "$(…)"``, a decoded name), which only the kernel sees resolved (EF-045).
SANDBOX_CLOSED_SECRETS: tuple[str, ...] = ("~/.ssh/identity", "~/.aws/credentials", "~/.ssh/*.pem", "~/.ssh/*.key", "~/.ssh/*_rsa",
                                          "~/.ssh/*_ed25519", "~/.ssh/*_ecdsa", "~/.ssh/*_dsa", "~/.ssh/*_ed25519_sk", "~/.ssh/*_ecdsa_sk")
#: The files in ``~/.ssh`` ssh needs to READ that hold no private key (everything else there is closed).
SSH_OPEN_NAMES: tuple[str, ...] = ("config", "known_hosts*", "*.pub", "authorized_keys*", "environment", "rc")


def sandbox_closed_secrets(home: str = "") -> tuple[str, ...]:
    """:data:`SANDBOX_CLOSED_SECRETS` plus every file already in ``~/.ssh`` that is not one of
    :data:`SSH_OPEN_NAMES` — a key under any name (``~/.ssh/github``, ``work.pem``) is closed too; the
    globs cover a key made later under a usual name (pentest 2026-12-03: only ``id_*`` was closed)."""
    folder = Path(home or Path.home()) / ".ssh"
    try:
        found = sorted(entry.name for entry in folder.iterdir() if entry.is_file()
                       and not any(fnmatch.fnmatch(entry.name, pattern) for pattern in SSH_OPEN_NAMES))
    except OSError:
        found = []
    return (*SANDBOX_CLOSED_SECRETS, *(f"~/.ssh/{name}" for name in found[:200]))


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


__all__ = ["DEFAULT_PROTECTED_PATHS", "SANDBOX_CLOSED_SECRETS", "SSH_OPEN_NAMES", "default_protected_paths", "sandbox_closed_secrets"]
